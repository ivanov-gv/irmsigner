package regress

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/cryptoservice"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	softHSMUserPIN         = "123456"
	softHSMSOPIN           = "87654321"
	softHSMLabel           = "IRMSigner regression"
	softHSMKeyID           = "test-key-regular"
	softHSMCertificateName = "SoftHSM regular key"
)

func TestSignPDFWithSoftHSM(t *testing.T) {
	service, certificate := newSoftHSMService(t)

	signedPDF, err := signTestPDF(t, service, certificate)

	require.NoError(t, err)
	verifySignedPDF(t, signedPDF, certificate.X509Cert)
}

func TestListCertificatesDuringSigning(t *testing.T) {
	service, certificate := newSoftHSMService(t)
	// SoftHSM always adds an empty slot, so listing ends with CKR_TOKEN_NOT_RECOGNIZED even when nothing else runs.
	// A signing in progress must not change that result.
	_, errAlone := service.ListHardwareCertificates()

	for range 5 {
		signingResult := make(chan error, 1)
		go func() {
			_, err := signTestPDF(t, service, certificate)
			signingResult <- err
		}()
		for signing := true; signing; {
			select {
			case err := <-signingResult:
				require.NoError(t, err, "listing certificates must not break a signing")
				signing = false
			default:
				_, err := service.ListHardwareCertificates()
				require.Equal(t, errAlone, err, "a signing must not break listing certificates")
			}
		}
	}
}

func signTestPDF(t *testing.T, service model.CryptoService, certificate *model.Certificate) ([]byte, error) {
	t.Helper()
	stamp := &model.StampImage{LowerLeftX: 10, LowerLeftY: 10, UpperRightX: 100, UpperRightY: 50}
	return service.SignPDF(buildRegressionPDF(t), stamp, &model.SignatureInfo{Name: "Test Signer"}, certificate, softHSMUserPIN)
}

// newSoftHSMService creates a temporary software token with one key and its certificate.
func newSoftHSMService(t *testing.T) (model.CryptoService, *model.Certificate) {
	t.Helper()
	modulePath := findSoftHSMModule()
	if modulePath == "" {
		message := "SoftHSM2 shared library libsofthsm2.so was not found"
		if os.Getenv("CI") == "true" {
			t.Fatal(message)
		}
		t.Skip(message)
	}
	tokenDirectory := filepath.Join(t.TempDir(), "tokens")
	require.NoError(t, os.Mkdir(tokenDirectory, 0o700))
	configurationPath := filepath.Join(t.TempDir(), "softhsm2.conf")
	configuration := fmt.Sprintf("directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n", tokenDirectory)
	require.NoError(t, os.WriteFile(configurationPath, []byte(configuration), 0o600))
	t.Setenv("SOFTHSM2_CONF", configurationPath)
	slotID := initializeSoftHSMToken(t, modulePath)
	x509Certificate := createSoftHSMObjects(t, modulePath, slotID)
	service, err := cryptoservice.New(&model.Config{Pkcs11Lib: modulePath})
	require.NoError(t, err)
	return service, &model.Certificate{SlotId: slotID, ObjId: []byte(softHSMKeyID), X509Cert: x509Certificate}
}

func verifySignedPDF(t *testing.T, signedPDF []byte, expectedCertificate *x509.Certificate) {
	t.Helper()
	contentsStart := bytes.Index(signedPDF, []byte("/Contents<"))
	if contentsStart < 0 {
		t.Fatal("signed PDF has no signature contents")
	}
	contentsStart += len("/Contents<")
	contentsEndOffset := bytes.IndexByte(signedPDF[contentsStart:], '>')
	if contentsEndOffset < 0 {
		t.Fatal("signed PDF has unterminated signature contents")
	}
	contentsEnd := contentsStart + contentsEndOffset
	contents, err := hex.DecodeString(string(signedPDF[contentsStart:contentsEnd]))
	if err != nil {
		t.Fatalf("hex.DecodeString [signature contents]: %v", err)
	}
	var signatureDER asn1.RawValue
	if _, err := asn1.Unmarshal(contents, &signatureDER); err != nil {
		t.Fatalf("asn1.Unmarshal [signature contents]: %v", err)
	}
	p7, err := pkcs7.Parse(signatureDER.FullBytes)
	if err != nil {
		t.Fatalf("pkcs7.Parse [signature contents]: %v", err)
	}
	if signerCertificate := p7.GetOnlySigner(); signerCertificate == nil || !signerCertificate.Equal(expectedCertificate) {
		t.Fatal("PKCS#7 signer certificate differs from the signing certificate")
	}
	byteRangeStart := bytes.Index(signedPDF, []byte("/ByteRange ["))
	if byteRangeStart < 0 {
		t.Fatal("signed PDF has no byte range")
	}
	byteRangeEndOffset := bytes.IndexByte(signedPDF[byteRangeStart:], ']')
	if byteRangeEndOffset < 0 {
		t.Fatal("signed PDF has unterminated byte range")
	}
	byteRangeEnd := byteRangeStart + byteRangeEndOffset
	byteRangeFields := strings.Fields(string(signedPDF[byteRangeStart+len("/ByteRange [") : byteRangeEnd]))
	if len(byteRangeFields) != 4 {
		t.Fatalf("PDF byte range has %d values; want 4", len(byteRangeFields))
	}
	byteRange := make([]int, len(byteRangeFields))
	for index, field := range byteRangeFields {
		byteRange[index], err = strconv.Atoi(field)
		if err != nil {
			t.Fatalf("strconv.Atoi [byte range value='%s']: %v", field, err)
		}
	}
	firstStart, firstLength, secondStart, secondLength := byteRange[0], byteRange[1], byteRange[2], byteRange[3]
	if firstStart < 0 || firstStart > len(signedPDF) || firstLength < 0 || firstLength > len(signedPDF)-firstStart || secondStart < 0 || secondStart > len(signedPDF) || secondLength < 0 || secondLength > len(signedPDF)-secondStart {
		t.Fatalf("invalid PDF byte range: %v", byteRange)
	}
	p7.Content = append(append([]byte(nil), signedPDF[firstStart:firstStart+firstLength]...), signedPDF[secondStart:secondStart+secondLength]...)
	if err := p7.Verify(); err != nil {
		t.Fatalf("PKCS#7 signature verification failed: %v", err)
	}
	if !bytes.Contains(signedPDF, []byte("/Name (Test Signer)")) || !bytes.Contains(signedPDF, []byte("/Rect [10.000000 10.000000 100.000000 50.000000]")) {
		t.Fatal("signed PDF omits the requested signer name or stamp position")
	}
}

func findSoftHSMModule() string {
	for _, modulePath := range []string{
		"/usr/lib/softhsm/libsofthsm2.so",
		"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib64/softhsm/libsofthsm2.so",
		"/usr/local/lib/softhsm/libsofthsm2.so",
	} {
		if _, err := os.Stat(modulePath); err == nil {
			return modulePath
		}
	}
	return ""
}

func initializeSoftHSMToken(t *testing.T, modulePath string) uint {
	t.Helper()
	func() {
		initializationContext := pkcs11.New(modulePath)
		require.NotNil(t, initializationContext)
		defer initializationContext.Destroy()
		require.NoError(t, initializationContext.Initialize())
		defer func() { _ = initializationContext.Finalize() }()
		slotIDs, err := initializationContext.GetSlotList(false)
		require.NoError(t, err)
		require.NotEmpty(t, slotIDs, "SoftHSM should provide an uninitialized slot")
		require.NoError(t, initializationContext.InitToken(slotIDs[0], softHSMSOPIN, softHSMLabel))
		session, err := initializationContext.OpenSession(slotIDs[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		require.NoError(t, err)
		defer func() { _ = initializationContext.CloseSession(session) }()
		require.NoError(t, initializationContext.Login(session, pkcs11.CKU_SO, softHSMSOPIN))
		require.NoError(t, initializationContext.InitPIN(session, softHSMUserPIN))
		require.NoError(t, initializationContext.Logout(session))
	}()

	tokenContext := pkcs11.New(modulePath)
	require.NotNil(t, tokenContext)
	defer tokenContext.Destroy()
	require.NoError(t, tokenContext.Initialize())
	defer func() { _ = tokenContext.Finalize() }()
	slotIDs, err := tokenContext.GetSlotList(true)
	require.NoError(t, err)
	require.NotEmpty(t, slotIDs, "the initialized SoftHSM token should have a slot")
	for _, slotID := range slotIDs {
		tokenInfo, err := tokenContext.GetTokenInfo(slotID)
		require.NoError(t, err)
		if strings.TrimSpace(tokenInfo.Label) == softHSMLabel {
			return slotID
		}
	}
	t.Fatalf("SoftHSM token with label %q was not found", softHSMLabel)
	return 0
}

func createSoftHSMObjects(t *testing.T, modulePath string, slotID uint) *x509.Certificate {
	t.Helper()
	context := pkcs11.New(modulePath)
	require.NotNil(t, context)
	defer context.Destroy()
	require.NoError(t, context.Initialize())
	defer func() { _ = context.Finalize() }()
	session, err := context.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	defer func() { _ = context.CloseSession(session) }()
	require.NoError(t, context.Login(session, pkcs11.CKU_USER, softHSMUserPIN))
	defer func() { _ = context.Logout(session) }()

	publicKey, err := createSoftHSMRSAKey(context, session, softHSMKeyID)
	require.NoError(t, err)
	certificateDER, certificate, err := makeSoftHSMCertificate(publicKey, softHSMCertificateName)
	require.NoError(t, err)
	_, err = context.CreateObject(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, false),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(softHSMKeyID)),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, softHSMCertificateName),
		pkcs11.NewAttribute(pkcs11.CKA_SERIAL_NUMBER, certificate.SerialNumber.Bytes()),
		pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, certificate.RawSubject),
		pkcs11.NewAttribute(pkcs11.CKA_ISSUER, certificate.RawIssuer),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, certificateDER),
	})
	require.NoError(t, err)
	return certificate
}

func createSoftHSMRSAKey(context *pkcs11.Ctx, session pkcs11.SessionHandle, keyID string) (*rsa.PublicKey, error) {
	publicKey, _, err := context.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, false),
			pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, 2048),
			pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
			pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(keyID)),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyID),
		})
	if err != nil {
		return nil, err
	}
	attributes, err := context.GetAttributeValue(session, publicKey, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil),
	})
	if err != nil {
		return nil, err
	}
	if len(attributes) != 2 || len(attributes[0].Value) == 0 || len(attributes[1].Value) == 0 {
		return nil, fmt.Errorf("SoftHSM returned an incomplete RSA public key")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(attributes[0].Value),
		E: int(new(big.Int).SetBytes(attributes[1].Value).Int64()),
	}, nil
}

func makeSoftHSMCertificate(publicKey *rsa.PublicKey, commonName string) ([]byte, *x509.Certificate, error) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Sanitized SoftHSM test issuer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		return nil, nil, err
	}
	issuerCertificate, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, nil, err
	}
	certificateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, issuerCertificate, publicKey, issuerKey)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, nil, err
	}
	return certificateDER, certificate, nil
}
