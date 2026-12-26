package tokenlogin

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mannulus-immortalis/irmsigner/internal/cryptoservice"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	softHSMUserPIN                       = "123456"
	softHSMSOPIN                         = "87654321"
	softHSMLabel                         = "IRMSigner regression"
	softHSMAlwaysAuthenticateCertificate = "SoftHSM always-authenticate key"
	softHSMRegularCertificate            = "SoftHSM regular key"
)

func TestSoftHSMEndToEnd(t *testing.T) {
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
	certificateByName := createSoftHSMObjects(t, modulePath, slotID)
	rootCryptoService, err := cryptoservice.New(&model.Config{Pkcs11Lib: modulePath})
	require.NoError(t, err)
	service := New(rootCryptoService, modulePath)
	certificates, err := service.ListHardwareCertificates()
	require.NoError(t, err)
	require.Len(t, certificates, 2, "the token should expose one ContentCommitment certificate per test key")
	listedCertificateByName := make(map[string]*model.Certificate, len(certificates))
	expectedKeyIDs := map[string]string{
		softHSMAlwaysAuthenticateCertificate: "test-key-always-auth",
		softHSMRegularCertificate:            "test-key-regular",
	}
	for _, certificate := range certificates {
		listedCertificateByName[certificate.X509Cert.Subject.CommonName] = certificate
	}
	for certificateName, expectedCertificate := range certificateByName {
		listedCertificate, ok := listedCertificateByName[certificateName]
		require.True(t, ok, "the test certificate should be listed")
		assert.Equal(t, expectedCertificate.SerialNumber, listedCertificate.X509Cert.SerialNumber)
		assert.Equal(t, expectedKeyIDs[certificateName], string(listedCertificate.ObjId))
	}

	inputPDF := buildTestPDF(t)
	stamp := &model.StampImage{LowerLeftX: 10, LowerLeftY: 10, UpperRightX: 100, UpperRightY: 50}
	for _, certificateName := range []string{softHSMAlwaysAuthenticateCertificate, softHSMRegularCertificate} {
		t.Run(certificateName, func(t *testing.T) {
			certificate := listedCertificateByName[certificateName]
			signedPDF, err := service.SignPDF(inputPDF, stamp, &model.SignatureInfo{Name: certificateName}, certificate, softHSMUserPIN)
			require.NoError(t, err)
			verifySignedPDF(t, signedPDF, certificate.X509Cert)
		})
	}

	t.Run("wrong PIN consumes one final try", func(t *testing.T) {
		prepareSoftHSMFinalPINTry(t, modulePath, slotID)
		certificate := listedCertificateByName[softHSMRegularCertificate]
		_, err := service.SignPDF(inputPDF, stamp, &model.SignatureInfo{Name: "wrong PIN"}, certificate, "wrong-test-pin")
		assert.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_PIN_INCORRECT), "one wrong PIN should be rejected without a retry")
		assertSoftHSMUserPINLocked(t, modulePath, slotID)
	})
}

func findSoftHSMModule() string {
	if output, err := exec.Command("ldconfig", "-p").Output(); err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			if !strings.Contains(line, "libsofthsm2.so") {
				continue
			}
			_, modulePath, found := strings.Cut(line, "=>")
			if !found {
				continue
			}
			modulePath = strings.TrimSpace(modulePath)
			if _, err := os.Stat(modulePath); err == nil {
				return modulePath
			}
		}
	}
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
	var initializedSlotIDs []uint
	func() {
		initializationContext := pkcs11.New(modulePath)
		require.NotNil(t, initializationContext)
		defer initializationContext.Destroy()
		require.NoError(t, initializationContext.Initialize())
		defer func() { _ = initializationContext.Finalize() }()
		var err error
		initializedSlotIDs, err = initializationContext.GetSlotList(false)
		require.NoError(t, err)
		require.NotEmpty(t, initializedSlotIDs, "SoftHSM should provide an uninitialized slot")
		require.NoError(t, initializationContext.InitToken(initializedSlotIDs[0], softHSMSOPIN, softHSMLabel))
	}()

	tokenContext := pkcs11.New(modulePath)
	require.NotNil(t, tokenContext)
	defer tokenContext.Destroy()
	require.NoError(t, tokenContext.Initialize())
	defer func() { _ = tokenContext.Finalize() }()
	slotIDs, err := tokenContext.GetSlotList(true)
	require.NoError(t, err)
	require.NotEmpty(t, slotIDs, "the initialized SoftHSM token should have a slot")
	return slotIDs[0]
}

func createSoftHSMObjects(t *testing.T, modulePath string, slotID uint) map[string]*x509.Certificate {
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

	certificateByName := make(map[string]*x509.Certificate, 2)
	for _, keyCase := range []struct {
		name               string
		keyID              string
		alwaysAuthenticate bool
	}{
		{name: softHSMAlwaysAuthenticateCertificate, keyID: "test-key-always-auth", alwaysAuthenticate: true},
		{name: softHSMRegularCertificate, keyID: "test-key-regular", alwaysAuthenticate: false},
	} {
		publicKey, err := createSoftHSMRSAKey(context, session, keyCase.keyID, keyCase.alwaysAuthenticate)
		require.NoError(t, err)
		certificateDER, certificate, err := makeSoftHSMCertificate(publicKey, keyCase.name)
		require.NoError(t, err)
		_, err = context.CreateObject(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, false),
			pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
			pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(keyCase.keyID)),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyCase.name),
			pkcs11.NewAttribute(pkcs11.CKA_SERIAL_NUMBER, certificate.SerialNumber.Bytes()),
			pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, certificate.RawSubject),
			pkcs11.NewAttribute(pkcs11.CKA_ISSUER, certificate.RawIssuer),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, certificateDER),
		})
		require.NoError(t, err)
		certificateByName[keyCase.name] = certificate
	}
	return certificateByName
}

func createSoftHSMRSAKey(context *pkcs11.Ctx, session pkcs11.SessionHandle, keyID string, alwaysAuthenticate bool) (*rsa.PublicKey, error) {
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
			pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_AUTHENTICATE, alwaysAuthenticate),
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
		PolicyIdentifiers:     []asn1.ObjectIdentifier{{1, 2, 3, 4}},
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

func prepareSoftHSMFinalPINTry(t *testing.T, modulePath string, slotID uint) {
	t.Helper()
	context := pkcs11.New(modulePath)
	require.NotNil(t, context)
	defer context.Destroy()
	require.NoError(t, context.Initialize())
	defer func() { _ = context.Finalize() }()
	session, err := context.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	defer func() { _ = context.CloseSession(session) }()
	for range 100 {
		tokenInfo, err := context.GetTokenInfo(slotID)
		require.NoError(t, err)
		if tokenInfo.Flags&pkcs11.CKF_USER_PIN_FINAL_TRY != 0 {
			return
		}
		err = context.Login(session, pkcs11.CKU_USER, "wrong-test-pin")
		require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_PIN_INCORRECT), "only recoverable wrong-PIN attempts are allowed while preparing the last try")
	}
	t.Fatal("SoftHSM did not report a final user PIN attempt after 100 failed logins")
}

func assertSoftHSMUserPINLocked(t *testing.T, modulePath string, slotID uint) {
	t.Helper()
	context := pkcs11.New(modulePath)
	require.NotNil(t, context)
	defer context.Destroy()
	require.NoError(t, context.Initialize())
	defer func() { _ = context.Finalize() }()
	tokenInfo, err := context.GetTokenInfo(slotID)
	require.NoError(t, err)
	assert.NotZero(t, tokenInfo.Flags&pkcs11.CKF_USER_PIN_LOCKED, "the single bad PIN on the final attempt should lock the test token")
}
