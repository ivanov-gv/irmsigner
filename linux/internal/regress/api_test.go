package regress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mannulus-immortalis/irmsigner/internal/api"
	"github.com/mannulus-immortalis/irmsigner/internal/cryptoservice"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	testCertificateSerialNumber = 0x123456789ABCDEF
	testCertificateKeyID        = "sanitized-test-key-id"
	testCertificateCommonName   = "Sanitized regression certificate"
	testSigningPassword         = "not-a-real-pin"
	testExpectedSignedDocument  = "sanitized signed document"
)

var testCertificateRecord *model.Certificate

func TestSignCustomFileReturnsCertNotFound(t *testing.T) {
	cryptoService := &fakeCryptoService{}
	logger := zerolog.Nop()
	service := api.New(&logger, &model.Config{}, cryptoService, &fakeGUI{})

	err := service.SignCustomFile(filepath.Join(t.TempDir(), "missing.pdf"), "unknown-certificate")

	assert.ErrorIs(t, err, model.ErrCertNotFound, "an unknown certificate must not be reported as a successful signature")
}

func TestSignCustomFileRejectsDamagedPDF(t *testing.T) {
	cryptoService, err := cryptoservice.New(&model.Config{
		Font: filepath.Join(testRepositoryDir, "img/LiberationSans-Regular.ttf"),
	})
	require.NoError(t, err)
	validPDF := buildRegressionPDF(t)
	damagedPDF := bytes.Replace(validPDF, []byte("/Root 1 0 R"), []byte("/Root 1x0 R"), 1)
	require.NotEqual(t, validPDF, damagedPDF, "the fixture should contain the damaged trailer root reference")
	inputPath := filepath.Join(t.TempDir(), "damaged.pdf")
	require.NoError(t, os.WriteFile(inputPath, damagedPDF, 0o600))
	gui := &fakeGUI{password: testSigningPassword}
	logger := zerolog.Nop()
	service := api.New(&logger, &model.Config{}, &certificateListingCryptoService{
		CryptoService: cryptoService,
		certificates:  []*model.Certificate{testCertificate()},
	}, gui)
	var signingError error
	callDidNotPanic := assert.NotPanics(t, func() {
		signingError = service.SignCustomFile(inputPath, testCertificateRecord.SerialNumber)
	}, "SignCustomFile must recover from a damaged PDF")
	if !callDidNotPanic {
		return
	}
	require.Error(t, signingError)
	assert.True(t, strings.HasPrefix(signingError.Error(), "can't read PDF"), "damaged PDF errors should identify the PDF read failure")
	assert.Equal(t, 1, gui.passwordRequestCount, "the call should pass the PIN prompt before parsing the damaged PDF")
}

func TestSignCustomFileReturnsDiskFullError(t *testing.T) {
	diskDirectory := os.Getenv("SMALL_DISK")
	if diskDirectory == "" {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("disk-full regression requires util-linux (unshare)")
		}
		diskDirectory = t.TempDir()
		testBinary, err := filepath.Abs(os.Args[0])
		require.NoError(t, err)
		commandContext, cancelCommand := context.WithTimeout(context.Background(), time.Minute)
		defer cancelCommand()
		command := exec.CommandContext(commandContext, unshare, "-rm", "sh", "-c", `mount -t tmpfs -o size=64k tmpfs "$1" && SMALL_DISK="$1" "$2" -test.run '^TestSignCustomFileReturnsDiskFullError$' -test.timeout=45s -test.v`, "disk-full", diskDirectory, testBinary)
		output, err := command.CombinedOutput()
		outputText := strings.ToLower(string(output))
		if err != nil && (strings.Contains(outputText, "operation not permitted") || strings.Contains(outputText, "permission denied")) {
			t.Skipf("disk-full regression skipped: this system does not allow user namespaces (unshare output: %s)", strings.TrimSpace(string(output)))
		}
		require.NoError(t, err, "disk-full sandbox did not complete within one minute: %s", output)
		return
	}

	inputPath := filepath.Join(diskDirectory, "input.pdf")
	require.NoError(t, os.WriteFile(inputPath, []byte("sanitized damaged PDF"), 0o600))
	cryptoService := &fakeCryptoService{
		certificates:   []*model.Certificate{testCertificate()},
		signedDocument: bytes.Repeat([]byte("s"), 1<<20),
	}
	logger := zerolog.Nop()
	service := api.New(&logger, &model.Config{}, cryptoService, &fakeGUI{password: testSigningPassword})

	err := service.SignCustomFile(inputPath, testCertificateRecord.SerialNumber)

	assert.Error(t, err, "writing a signed PDF larger than the available filesystem must fail")
}

func TestPortalReturnsSignedDocumentWhenReadOnly(t *testing.T) {
	cryptoService := &fakeCryptoService{
		certificates:   []*model.Certificate{testCertificate()},
		signedDocument: []byte(testExpectedSignedDocument),
	}
	enterReadOnlyTestDirectory(t)
	address := startTestAPIServer(t, cryptoService, &fakeGUI{password: testSigningPassword})
	response, err := postSignRequest(t, address)
	require.NoError(t, err)
	defer response.Body.Close()
	body := new(bytes.Buffer)
	_, err = body.ReadFrom(response.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, response.StatusCode, "failure to save the local copy must not reject a valid portal signature")
	if response.StatusCode == http.StatusOK {
		var encodedResponse string
		require.NoError(t, json.Unmarshal(body.Bytes(), &encodedResponse))
		var signedResponse model.FieldSignResponse
		require.NoError(t, json.Unmarshal([]byte(encodedResponse), &signedResponse))
		require.NotNil(t, signedResponse.SignedFileStream)
		signedDocument, err := base64.StdEncoding.DecodeString(*signedResponse.SignedFileStream)
		require.NoError(t, err)
		assert.Equal(t, []byte(testExpectedSignedDocument), signedDocument)
	}
}

func TestPortalLocalCopyFailureShowsWindow(t *testing.T) {
	cryptoService := &fakeCryptoService{
		certificates:   []*model.Certificate{testCertificate()},
		signedDocument: []byte(testExpectedSignedDocument),
	}
	enterReadOnlyTestDirectory(t)
	address := startTestAPIServer(t, cryptoService, &passwordBypassGUI{GUI: applicationGUI})
	response, err := postSignRequest(t, address)
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode, "the signed document should still be returned when the local copy cannot be written")
	assert.Eventually(t, func() bool {
		return windowContainingText(t, "permission denied") != nil
	}, 3*time.Second, 20*time.Millisecond, "a failed local copy should be shown in a window")
	closeWindowByTitle(t, "IRMSigner Error")
}

func TestPortalSigningErrorShowsWindow(t *testing.T) {
	signingError := errors.New("sanitized portal signing failure")
	cryptoService := &fakeCryptoService{
		certificates: []*model.Certificate{testCertificate()},
		signError:    signingError,
	}
	address := startTestAPIServer(t, cryptoService, &passwordBypassGUI{GUI: applicationGUI})
	response, err := postSignRequest(t, address)
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, response.StatusCode)
	var responseBody map[string]string
	require.NoError(t, json.NewDecoder(response.Body).Decode(&responseBody))
	assert.Contains(t, responseBody["error"], signingError.Error(), "a portal signing failure must be visible in the caller's response")
	assert.Eventually(t, func() bool {
		return windowContainingText(t, signingError.Error()) != nil
	}, 3*time.Second, 20*time.Millisecond, "a portal signing failure should be shown in a window")
	closeWindowByTitle(t, "IRMSigner Error")
}

func startTestAPIServer(t *testing.T, cryptoService model.CryptoService, gui model.GUI) string {
	t.Helper()
	portListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := portListener.Addr().String()
	require.NoError(t, portListener.Close())
	logger := zerolog.New(os.Stderr)
	service := api.New(&logger, &model.Config{Listen: address}, cryptoService, gui)
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- service.Run(address)
	}()
	require.Eventually(t, func() bool {
		connection, dialErr := net.DialTimeout("tcp", address, 10*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = connection.Close()
		return true
	}, 3*time.Second, 10*time.Millisecond, "the test API server did not start")
	t.Cleanup(func() {
		service.Close()
		select {
		case serverErr := <-serverErrors:
			assert.ErrorIs(t, serverErr, http.ErrServerClosed)
		case <-time.After(3 * time.Second):
			t.Error("API server did not stop after Close")
		}
	})
	return address
}

func testCertificate() *model.Certificate {
	certificate := *testCertificateRecord
	return &certificate
}

// makeTestCertificate builds a valid, sanitized certificate record for UI and API fixtures.
func makeTestCertificate(serialNumber int64, commonName, keyID string, slotID uint) (*model.Certificate, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	serialNumberBigInt := big.NewInt(serialNumber)
	certificateTemplate := &x509.Certificate{
		SerialNumber:          serialNumberBigInt,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		PolicyIdentifiers:     []asn1.ObjectIdentifier{{1, 2, 3, 4}},
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, certificateTemplate, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, err
	}
	serialNumberBytes := serialNumberBigInt.Bytes()
	serialNumberHex := fmt.Sprintf("%X", serialNumberBytes)
	thumbprint := fmt.Sprintf("%X", sha1.Sum(certificate.Raw))
	return &model.Certificate{
		SerialNumber: serialNumberHex,
		Thumbprint:   thumbprint,
		IssuedTo:     certificate.Subject.CommonName,
		ValidTill:    certificate.NotAfter,
		X509Cert:     certificate,
		SlotId:       slotID,
		ObjId:        []byte(keyID),
	}, nil
}

func buildRegressionPDF(t *testing.T) []byte {
	t.Helper()
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> >>",
	}
	pdfData := []byte("%PDF-1.4\n")
	objectOffsets := []int{0}
	for index, object := range objects {
		objectOffsets = append(objectOffsets, len(pdfData))
		pdfData = append(pdfData, []byte(strconv.Itoa(index+1)+" 0 obj\n"+object+"\nendobj\n")...)
	}
	xrefOffset := len(pdfData)
	pdfData = append(pdfData, []byte("xref\n0 "+strconv.Itoa(len(objects)+1)+"\n0000000000 65535 f \n")...)
	for _, offset := range objectOffsets[1:] {
		pdfData = append(pdfData, []byte(fmt.Sprintf("%010d 00000 n \n", offset))...)
	}
	trailer := fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return append(pdfData, []byte(trailer)...)
}

type fakeCryptoService struct {
	certificates   []*model.Certificate
	signedDocument []byte
	signError      error
}

type certificateListingCryptoService struct {
	model.CryptoService
	certificates []*model.Certificate
}

func (service *certificateListingCryptoService) ListHardwareCertificates() ([]*model.Certificate, error) {
	return service.certificates, nil
}

func (service *fakeCryptoService) ListHardwareCertificates() ([]*model.Certificate, error) {
	return service.certificates, nil
}

func (*fakeCryptoService) GetDefaultStampPos() (float64, float64) {
	return 100, 100
}

func (*fakeCryptoService) GetPageSize([]byte, int) (float64, float64, error) {
	return 612, 792, nil
}

func (*fakeCryptoService) MakeIRMSStamp([]string, float64, float64) (*model.StampImage, error) {
	return &model.StampImage{LowerLeftX: 10, LowerLeftY: 10, UpperRightX: 100, UpperRightY: 50}, nil
}

func (*fakeCryptoService) MakeCustomStamp([]string, float64, float64) (*model.StampImage, error) {
	return &model.StampImage{LowerLeftX: 10, LowerLeftY: 10, UpperRightX: 100, UpperRightY: 50}, nil
}

func (service *fakeCryptoService) SignPDF([]byte, *model.StampImage, *model.SignatureInfo, *model.Certificate, string) ([]byte, error) {
	return service.signedDocument, service.signError
}

type fakeGUI struct {
	password             string
	passwordRequestCount int
}

func (*fakeGUI) UpdateList([]*model.Certificate) {}

func (gui *fakeGUI) RequestPass(string) string {
	gui.passwordRequestCount++
	if gui.password != "" {
		return gui.password
	}
	return testSigningPassword
}

func (*fakeGUI) OnFileDrop(model.FileDropFunc) {}

func (*fakeGUI) StartSpinner() (func(), error) {
	return func() {}, nil
}

func (*fakeGUI) ShowMessage(string, string) error {
	return nil
}

func (*fakeGUI) Stop() {}

func (*fakeGUI) Run() {}

type passwordBypassGUI struct {
	model.GUI
}

func (*passwordBypassGUI) RequestPass(string) string {
	return testSigningPassword
}

func postSignRequest(t *testing.T, address string) (*http.Response, error) {
	t.Helper()
	request := model.FieldSignRequest{
		SigningFileStream:            base64.StdEncoding.EncodeToString([]byte("sanitized input PDF")),
		SigningCertificateThumbprint: testCertificateRecord.Thumbprint,
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	httpRequest, err := http.NewRequest(http.MethodPost, "http://"+address+"/api/fieldSign", bytes.NewReader(requestJSON))
	if err != nil {
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	return client.Do(httpRequest)
}

func enterReadOnlyTestDirectory(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("read-only directory behavior cannot be checked as root, which bypasses directory write permissions")
	}
	readOnlyDirectory := t.TempDir()
	require.NoError(t, os.Chmod(readOnlyDirectory, 0o500))
	t.Cleanup(func() {
		if err := os.Chmod(readOnlyDirectory, 0o700); err != nil {
			t.Errorf("restore read-only fixture permissions: %v", err)
		}
	})
	t.Chdir(readOnlyDirectory)
}
