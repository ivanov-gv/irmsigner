package tokenlogin

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/mannulus-immortalis/irmsigner/internal/sign"
	"github.com/miekg/pkcs11"
)

func TestSignPDFFallbackProducesSignedPDF(t *testing.T) {
	privateKey, certificate := newTestRSAKeyAndCertificate(t)
	inputPDF := buildTestPDF(t)
	authorError := authorSignError(t, inputPDF, certificate)
	if !errors.Is(authorError, pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)) {
		t.Fatalf("author sign error = %v; want CKR_USER_NOT_LOGGED_IN", authorError)
	}
	fakeToken := &fakePKCS11{privateKey: privateKey}
	author := &testCryptoService{signErr: authorError}
	service := New(author, "test-module")
	service.newPKCS11 = func(string) pkcs11Context { return fakeToken }
	stamp := &model.StampImage{LowerLeftX: 10, LowerLeftY: 10, UpperRightX: 100, UpperRightY: 50}
	signatureInfo := &model.SignatureInfo{Name: "Fallback Signer"}
	certificateInfo := &model.Certificate{X509Cert: certificate, SlotId: testSlotID, ObjId: []byte("key-id")}
	signedPDF, err := service.SignPDF(inputPDF, stamp, signatureInfo, certificateInfo, testPIN)
	if err != nil {
		t.Fatalf("SignPDF() error = %v", err)
	}
	if len(signedPDF) <= len(inputPDF) || author.signCalls != 1 {
		t.Fatalf("signed PDF length = %d; input length = %d; author calls = %d", len(signedPDF), len(inputPDF), author.signCalls)
	}
	verifySignedPDF(t, signedPDF, certificate)
}

func authorSignError(t *testing.T, inputPDF []byte, certificate *x509.Certificate) error {
	t.Helper()
	input := bytes.NewReader(inputPDF)
	pdfReader, err := pdf.NewReader(input, int64(len(inputPDF)))
	if err != nil {
		t.Fatalf("pdf.NewReader [size='%d']: %v", len(inputPDF), err)
	}
	var output bytes.Buffer
	return sign.Sign(input, &output, pdfReader, int64(len(inputPDF)), sign.SignData{
		Signature:       sign.SignDataSignature{CertType: sign.ApprovalSignature},
		Signer:          errorSigner{publicKey: certificate.PublicKey, err: pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)},
		DigestAlgorithm: crypto.SHA256,
		Certificate:     certificate,
	})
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
	if !bytes.Contains(signedPDF, []byte("/Name (Fallback Signer)")) || !bytes.Contains(signedPDF, []byte("/Rect [10.000000 10.000000 100.000000 50.000000]")) {
		t.Fatal("signed PDF omits the requested signer name or stamp position")
	}
}

func buildTestPDF(t *testing.T) []byte {
	t.Helper()
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> >>",
	}
	pdf := []byte("%PDF-1.4\n")
	objectOffsets := []int{0}
	for index, object := range objects {
		objectOffsets = append(objectOffsets, len(pdf))
		pdf = append(pdf, []byte(strconv.Itoa(index+1)+" 0 obj\n"+object+"\nendobj\n")...)
	}
	xrefOffset := len(pdf)
	pdf = append(pdf, []byte("xref\n0 "+strconv.Itoa(len(objects)+1)+"\n0000000000 65535 f \n")...)
	for _, offset := range objectOffsets[1:] {
		pdf = append(pdf, []byte(fmt.Sprintf("%010d 00000 n \n", offset))...)
	}
	trailer := fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return append(pdf, []byte(trailer)...)
}

func newTestRSAKeyAndCertificate(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test signing certificate"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	return privateKey, certificate
}

type errorSigner struct {
	publicKey crypto.PublicKey
	err       error
}

func (s errorSigner) Public() crypto.PublicKey                                  { return s.publicKey }
func (s errorSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, s.err }
