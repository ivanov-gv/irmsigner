package api

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/miekg/pkcs11"
	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/keyring"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	testSavedPIN = "safe-test-pin"
	testTypedPIN = "typed-test-pin"
)

type pinTestCrypto struct {
	model.CryptoService
	info         []model.TokenInfo
	infoErrors   []error
	calls        int
	certificates []*model.Certificate
	signCalls    int
	stampError   error
	mutex        sync.Mutex
}

func (c *pinTestCrypto) TokenInfo(uint) (model.TokenInfo, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	index := c.calls
	c.calls++
	if index < len(c.infoErrors) && c.infoErrors[index] != nil {
		return model.TokenInfo{}, c.infoErrors[index]
	}
	if index >= len(c.info) {
		index = len(c.info) - 1
	}
	return c.info[index], nil
}

func (c *pinTestCrypto) ListHardwareCertificates() ([]*model.Certificate, error) {
	return c.certificates, nil
}

func (c *pinTestCrypto) MakeIRMSStamp([]string, float64, float64) (*model.StampImage, error) {
	return &model.StampImage{}, nil
}

func (c *pinTestCrypto) GetDefaultStampPos() (float64, float64) {
	return 10, 10
}

func (c *pinTestCrypto) GetPageSize([]byte, int) (float64, float64, error) {
	return 100, 100, nil
}

func (c *pinTestCrypto) MakeCustomStamp([]string, float64, float64) (*model.StampImage, error) {
	if c.stampError != nil {
		return nil, c.stampError
	}
	return &model.StampImage{UpperRightX: 20, UpperRightY: 20}, nil
}

func (c *pinTestCrypto) SignPDF([]byte, *model.StampImage, *model.SignatureInfo, *model.Certificate, string) ([]byte, error) {
	c.signCalls++
	return []byte("sanitized-signed-document"), nil
}

type pinTestGUI struct {
	model.GUI
	pass            string
	save            bool
	passCalls       int
	passOrSaveCalls int
	message         chan [2]string
}

func (g *pinTestGUI) RequestPass(string) string {
	g.passCalls++
	return g.pass
}

func (g *pinTestGUI) RequestPassOrSave(string) (string, bool) {
	g.passOrSaveCalls++
	return g.pass, g.save
}

func (g *pinTestGUI) UpdateList([]*model.Certificate) {}

func (g *pinTestGUI) StartSpinner() (func(), error) {
	return func() {}, nil
}

func (g *pinTestGUI) ShowMessage(text, status string) error {
	if g.message != nil {
		g.message <- [2]string{text, status}
	}
	return nil
}

type pinTestKeyring struct {
	hasPIN    bool
	pin       string
	hasError  error
	readError error
	saveError error
	hasCalls  atomic.Int32
	readCalls atomic.Int32
	saveCalls atomic.Int32
}

func newPINTestAPI(t *testing.T) (*api, *pinTestGUI, *pinTestCrypto, *pinTestKeyring) {
	t.Helper()
	gui := &pinTestGUI{pass: testTypedPIN}
	crypto := &pinTestCrypto{info: []model.TokenInfo{testTokenInfo()}}
	store := &pinTestKeyring{hasPIN: true, pin: testSavedPIN}
	app := &api{crypto: crypto, gui: gui}
	app.pinState.refusedPINDir = t.TempDir()
	app.pinState.hasPIN = func(keyring.Token) (bool, error) {
		store.hasCalls.Add(1)
		return store.hasPIN, store.hasError
	}
	app.pinState.readPIN = func(keyring.Token) (string, error) {
		store.readCalls.Add(1)
		return store.pin, store.readError
	}
	app.pinState.savePIN = func(_ keyring.Token, _ string) error {
		store.saveCalls.Add(1)
		return store.saveError
	}
	return app, gui, crypto, store
}

func testTokenInfo() model.TokenInfo {
	return model.TokenInfo{
		Label:        "sanitized-test-token",
		Serial:       "sanitized-test-serial",
		Manufacturer: "sanitized-test-maker",
		Model:        "sanitized-test-model",
	}
}

func testPINCertificate() *model.Certificate {
	return &model.Certificate{
		SerialNumber: "sanitized-cert-serial",
		Thumbprint:   "sanitized-cert-thumbprint",
		IssuedTo:     "Sanitized Signer",
		ValidTill:    time.Date(2028, time.January, 1, 0, 0, 0, 0, time.UTC),
		X509Cert:     &x509.Certificate{Subject: pkix.Name{CommonName: "Sanitized Signer"}},
		SlotId:       1,
		ObjId:        []byte{1, 2, 3},
	}
}

func TestRequestPINFallsBackWhenSavedPINIsNotAllowed(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	for _, testCase := range []struct {
		name      string
		allowed   bool
		info      model.TokenInfo
		infoError error
		wantInfo  int
	}{
		{name: "not allowed"},
		{name: "token info error", allowed: true, info: testTokenInfo(), infoError: errors.New("test token info failure"), wantInfo: 1},
		{name: "incomplete token", allowed: true, info: model.TokenInfo{Label: "label"}, wantInfo: 1},
		{name: "PIN at risk", allowed: true, info: model.TokenInfo{Label: "label", Serial: "serial", Manufacturer: "maker", Model: "model", PINAtRisk: true}, wantInfo: 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			app, gui, crypto, store := newPINTestAPI(t)
			if testCase.info != (model.TokenInfo{}) {
				crypto.info[0] = testCase.info
			}
			if testCase.infoError != nil {
				crypto.infoErrors = []error{testCase.infoError}
			}
			pin, done := app.requestPIN(testPINCertificate(), testCase.allowed)
			done(nil)
			if pin != testTypedPIN || gui.passCalls != 1 || gui.passOrSaveCalls != 0 {
				t.Fatalf("fallback returned (%q), old/new prompt calls = (%d, %d)", pin, gui.passCalls, gui.passOrSaveCalls)
			}
			if crypto.calls != testCase.wantInfo || store.hasCalls.Load() != 0 || store.readCalls.Load() != 0 {
				t.Fatalf("saved-PIN lookup calls: TokenInfo=%d HasPIN=%d ReadPIN=%d", crypto.calls, store.hasCalls.Load(), store.readCalls.Load())
			}
		})
	}
}

func TestRequestPINRechecksTokenBeforeUsingSavedPIN(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	for _, testCase := range []struct {
		name      string
		current   model.TokenInfo
		wantSaved bool
	}{
		{name: "same token", current: testTokenInfo(), wantSaved: true},
		{name: "token changed", current: model.TokenInfo{Label: "different-token", Serial: "different-serial", Manufacturer: "different-maker", Model: "different-model"}},
		{name: "PIN became risky", current: model.TokenInfo{Label: "sanitized-test-token", Serial: "sanitized-test-serial", Manufacturer: "sanitized-test-maker", Model: "sanitized-test-model", PINAtRisk: true}},
		{name: "token info recheck failed", current: testTokenInfo()},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			app, gui, crypto, _ := newPINTestAPI(t)
			crypto.info = []model.TokenInfo{testTokenInfo(), testCase.current}
			if testCase.name == "token info recheck failed" {
				crypto.infoErrors = []error{nil, errors.New("test token info failure")}
			}
			pin, done := app.requestPIN(testPINCertificate(), true)
			done(nil)
			if testCase.wantSaved {
				if pin != testSavedPIN || gui.passCalls != 0 || gui.passOrSaveCalls != 0 {
					t.Fatalf("valid saved PIN result: pin=%q old/new prompt calls=(%d, %d)", pin, gui.passCalls, gui.passOrSaveCalls)
				}
				return
			}
			if pin != testTypedPIN || gui.passCalls != 0 || gui.passOrSaveCalls != 1 {
				t.Fatalf("changed token fallback: pin=%q old/new prompt calls=(%d, %d)", pin, gui.passCalls, gui.passOrSaveCalls)
			}
		})
	}
}

func TestRequestPINStopsWhenKeyringAuthorizationIsDismissed(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	store.readError = keyring.ErrAuthorizationDismissed
	pin, done := app.requestPIN(testPINCertificate(), true)
	done(nil)
	if pin != "" || gui.passCalls != 0 || gui.passOrSaveCalls != 0 {
		t.Fatalf("dismissal result: pin=%q old/new prompt calls=(%d, %d)", pin, gui.passCalls, gui.passOrSaveCalls)
	}
}

func TestRequestPINRemembersARefusedSavedPIN(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	pin, done := app.requestPIN(testPINCertificate(), true)
	if pin != testSavedPIN {
		t.Fatalf("requestPIN() = %q, want saved PIN", pin)
	}
	done(fmt.Errorf("signing failed: %w", pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)))
	done(nil)
	markerPath, err := app.refusedPINMarkerPath(keyring.Token{
		Label: "sanitized-test-token", Serial: "sanitized-test-serial", Manufacturer: "sanitized-test-maker", Model: "sanitized-test-model",
	})
	if err != nil {
		t.Fatalf("refusedPINMarkerPath() error = %v", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("refused PIN marker was not persisted: %v", err)
	}
	otherApp, otherGUI, _, otherStore := newPINTestAPI(t)
	otherApp.pinState.refusedPINDir = app.pinState.refusedPINDir
	otherApp.requestPIN(testPINCertificate(), true)
	if otherGUI.passOrSaveCalls != 1 || otherStore.readCalls.Load() != 0 || gui.passOrSaveCalls != 0 || store.readCalls.Load() != 1 {
		t.Fatalf("refused PIN was reused after API restart: first prompts=%d reads=%d, next prompts=%d reads=%d", gui.passOrSaveCalls, store.readCalls.Load(), otherGUI.passOrSaveCalls, otherStore.readCalls.Load())
	}
}

func TestRequestPINKeepsRefusalInMemoryWhenPersistenceFails(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	blockerPath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockerPath, nil, 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	_, done := app.requestPIN(testPINCertificate(), true)
	app.pinState.refusedPINDir = blockerPath
	done(pkcs11.Error(pkcs11.CKR_PIN_LOCKED))
	app.requestPIN(testPINCertificate(), true)
	if gui.passOrSaveCalls != 1 || store.readCalls.Load() != 1 {
		t.Fatalf("failed marker write did not retain refusal: prompt calls=%d, reads=%d", gui.passOrSaveCalls, store.readCalls.Load())
	}
}

func TestRequestPINDoesNotReuseSavedPINConcurrently(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	firstPIN, firstDone := app.requestPIN(testPINCertificate(), true)
	secondPIN, secondDone := app.requestPIN(testPINCertificate(), true)
	if firstPIN != testSavedPIN || secondPIN != testTypedPIN || gui.passOrSaveCalls != 1 || store.readCalls.Load() != 1 {
		t.Fatalf("concurrent PIN choices: first=%q second=%q prompt calls=%d reads=%d", firstPIN, secondPIN, gui.passOrSaveCalls, store.readCalls.Load())
	}
	firstDone(pkcs11.Error(pkcs11.CKR_PIN_INVALID))
	secondDone(nil)
	thirdPIN, thirdDone := app.requestPIN(testPINCertificate(), true)
	thirdDone(nil)
	if thirdPIN != testTypedPIN || gui.passOrSaveCalls != 2 || store.readCalls.Load() != 1 {
		t.Fatalf("refused concurrent PIN was reused: third=%q prompt calls=%d reads=%d", thirdPIN, gui.passOrSaveCalls, store.readCalls.Load())
	}
}

func TestRequestPINFallsBackWhileKeyringIsBusy(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	readStarted := make(chan struct{})
	releaseRead := make(chan struct{})
	app.pinState.readPIN = func(keyring.Token) (string, error) {
		store.readCalls.Add(1)
		close(readStarted)
		<-releaseRead
		return testSavedPIN, nil
	}
	type result struct {
		pin  string
		done func(error)
	}
	firstResult := make(chan result, 1)
	go func() {
		pin, done := app.requestPIN(testPINCertificate(), true)
		firstResult <- result{pin: pin, done: done}
	}()
	select {
	case <-readStarted:
	case <-time.After(time.Second):
		t.Fatal("first saved PIN read did not start")
	}
	secondPIN, secondDone := app.requestPIN(testPINCertificate(), true)
	if secondPIN != testTypedPIN || gui.passOrSaveCalls != 1 {
		t.Fatalf("busy keyring did not open PIN window: pin=%q prompt calls=%d", secondPIN, gui.passOrSaveCalls)
	}
	close(releaseRead)
	first := <-firstResult
	first.done(nil)
	secondDone(nil)
	if first.pin != testSavedPIN || store.readCalls.Load() != 1 {
		t.Fatalf("keyring read result: pin=%q, reads=%d", first.pin, store.readCalls.Load())
	}
}

func TestTypedPINIsSavedOnlyAfterSuccessfulSignature(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	t.Run("signing error skips save", func(t *testing.T) {
		app, gui, _, store := newPINTestAPI(t)
		gui.save = true
		store.hasPIN = false
		_, done := app.requestPIN(testPINCertificate(), true)
		done(errors.New("test signing failure"))
		time.Sleep(10 * time.Millisecond)
		if store.saveCalls.Load() != 0 {
			t.Fatalf("saved PIN after failed signature %d times", store.saveCalls.Load())
		}
	})

	t.Run("successful signature saves and clears refusal marker", func(t *testing.T) {
		app, gui, _, store := newPINTestAPI(t)
		gui.save = true
		store.hasPIN = false
		token := keyring.Token{Label: "sanitized-test-token", Serial: "sanitized-test-serial", Manufacturer: "sanitized-test-maker", Model: "sanitized-test-model"}
		if err := app.writeRefusedPINMarker(token); err != nil {
			t.Fatalf("writeRefusedPINMarker() error = %v", err)
		}
		saved := make(chan struct{})
		app.pinState.savePIN = func(keyring.Token, string) error {
			store.saveCalls.Add(1)
			close(saved)
			return nil
		}
		_, done := app.requestPIN(testPINCertificate(), true)
		done(nil)
		select {
		case <-saved:
		case <-time.After(time.Second):
			t.Fatal("saved PIN write did not start")
		}
		deadline := time.Now().Add(time.Second)
		for {
			_, err := os.Stat(mustMarkerPath(t, app, token))
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("refused PIN marker was not removed: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
		if store.saveCalls.Load() != 1 {
			t.Fatalf("SavePIN called %d times, want 1", store.saveCalls.Load())
		}
	})
}

func TestTypedPINSaveFailureShowsSafeWarning(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	app, gui, _, store := newPINTestAPI(t)
	gui.save = true
	gui.message = make(chan [2]string, 1)
	store.hasPIN = false
	store.saveError = errors.New("sanitized storage failure")
	_, done := app.requestPIN(testPINCertificate(), true)
	done(nil)
	select {
	case message := <-gui.message:
		if message != [2]string{"The PIN was not saved. The document is signed.", "Warning"} {
			t.Fatalf("warning = %q, want safe save warning", message)
		}
	case <-time.After(time.Second):
		t.Fatal("PIN save failure did not show a warning")
	}
}

func TestAllowsSavedPINRequiresExactOriginAndLoopback(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		origin     string
		remoteAddr string
		want       bool
	}{
		{name: "IPv4 loopback", origin: irmsPortalOrigin, remoteAddr: "127.0.0.1:1234", want: true},
		{name: "IPv6 loopback", origin: irmsPortalOrigin, remoteAddr: "[::1]:1234", want: true},
		{name: "wrong origin", origin: "https://example.test", remoteAddr: "127.0.0.1:1234"},
		{name: "trailing slash", origin: irmsPortalOrigin + "/", remoteAddr: "127.0.0.1:1234"},
		{name: "remote address", origin: irmsPortalOrigin, remoteAddr: "192.0.2.10:1234"},
		{name: "forwarded header is irrelevant", origin: irmsPortalOrigin, remoteAddr: "192.0.2.10"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if got := allowsSavedPIN(testCase.origin, testCase.remoteAddr); got != testCase.want {
				t.Fatalf("allowsSavedPIN(%q, %q) = %t, want %t", testCase.origin, testCase.remoteAddr, got, testCase.want)
			}
		})
	}
}

func TestSignFileUsesSavePINPromptForAllowedPortalRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Chdir(t.TempDir())
	certificate := testPINCertificate()
	certificate.Thumbprint = "sanitized-test-thumbprint"
	crypto := &pinTestCrypto{
		info:         []model.TokenInfo{testTokenInfo()},
		certificates: []*model.Certificate{certificate},
	}
	gui := &pinTestGUI{pass: testTypedPIN}
	app, _, _, store := newPINTestAPI(t)
	app.crypto = crypto
	app.gui = gui
	app.cfg = &model.Config{}
	app.pinState.refusedPINDir = t.TempDir()
	app.pinState.hasPIN = func(keyring.Token) (bool, error) {
		store.hasCalls.Add(1)
		return false, nil
	}
	logger := zerolog.New(io.Discard)
	app.log = &logger

	body, err := json.Marshal(model.FieldSignRequest{
		SigningFileStream:            base64.StdEncoding.EncodeToString([]byte("sanitized-test-pdf")),
		SigningCertificateThumbprint: certificate.Thumbprint,
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/fieldSign", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Origin", irmsPortalOrigin)
	response := httptest.NewRecorder()
	router := gin.New()
	router.POST("/api/fieldSign", app.SignFile)
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || gui.passCalls != 0 || gui.passOrSaveCalls != 1 || crypto.signCalls != 1 {
		t.Fatalf("SignFile result: status=%d old/new PIN prompts=(%d, %d), SignPDF calls=%d", response.Code, gui.passCalls, gui.passOrSaveCalls, crypto.signCalls)
	}
}

func TestSignFileDoesNotSavePINWhenRequestFailsBeforeSigning(t *testing.T) {
	gin.SetMode(gin.TestMode)
	certificate := testPINCertificate()
	certificate.Thumbprint = "sanitized-test-thumbprint"
	crypto := &pinTestCrypto{
		info:         []model.TokenInfo{testTokenInfo()},
		certificates: []*model.Certificate{certificate},
	}
	gui := &pinTestGUI{pass: testTypedPIN, save: true}
	app, _, _, store := newPINTestAPI(t)
	app.crypto = crypto
	app.gui = gui
	app.cfg = &model.Config{}
	app.pinState.hasPIN = func(keyring.Token) (bool, error) { return false, nil }
	logger := zerolog.New(io.Discard)
	app.log = &logger

	body, err := json.Marshal(model.FieldSignRequest{
		SigningFileStream:            "not-base64",
		SigningCertificateThumbprint: certificate.Thumbprint,
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/fieldSign", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Origin", irmsPortalOrigin)
	response := httptest.NewRecorder()
	router := gin.New()
	router.POST("/api/fieldSign", app.SignFile)
	router.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || gui.passOrSaveCalls != 1 || crypto.signCalls != 0 || store.saveCalls.Load() != 0 {
		t.Fatalf("pre-sign failure result: status=%d prompt calls=%d SignPDF calls=%d SavePIN calls=%d", response.Code, gui.passOrSaveCalls, crypto.signCalls, store.saveCalls.Load())
	}
}

func TestSignCustomFileUsesSavePINPromptAndSkipsSaveOnStampFailure(t *testing.T) {
	if !keyring.Supported() {
		t.Skip("saved-PIN keyring is unavailable on this platform")
	}
	for _, testCase := range []struct {
		name       string
		stampError error
		wantSigned bool
	}{
		{name: "signs with save-capable prompt", wantSigned: true},
		{name: "stamp failure does not save PIN", stampError: errors.New("sanitized stamp failure")},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			certificate := testPINCertificate()
			crypto := &pinTestCrypto{
				info:         []model.TokenInfo{testTokenInfo()},
				certificates: []*model.Certificate{certificate},
				stampError:   testCase.stampError,
			}
			gui := &pinTestGUI{pass: testTypedPIN, save: true}
			app, _, _, store := newPINTestAPI(t)
			app.crypto = crypto
			app.gui = gui
			app.pinState.hasPIN = func(keyring.Token) (bool, error) { return false, nil }
			logger := zerolog.New(io.Discard)
			app.log = &logger
			inputFilename := filepath.Join(t.TempDir(), "sanitized-test.pdf")
			if err := os.WriteFile(inputFilename, []byte("sanitized PDF fixture"), 0o600); err != nil {
				t.Fatalf("os.WriteFile() error = %v", err)
			}

			err := app.SignCustomFile(inputFilename, certificate.SerialNumber)
			if gui.passCalls != 0 || gui.passOrSaveCalls != 1 {
				t.Fatalf("custom file PIN prompts: old/new=(%d, %d)", gui.passCalls, gui.passOrSaveCalls)
			}
			if testCase.wantSigned {
				if err != nil || crypto.signCalls != 1 {
					t.Fatalf("SignCustomFile() error = %v, SignPDF calls = %d", err, crypto.signCalls)
				}
				return
			}
			if err == nil || crypto.signCalls != 0 || store.saveCalls.Load() != 0 {
				t.Fatalf("stamp failure result: error=%v SignPDF calls=%d SavePIN calls=%d", err, crypto.signCalls, store.saveCalls.Load())
			}
		})
	}
}

func TestIsRefusedPINError(t *testing.T) {
	for _, code := range []uint{pkcs11.CKR_PIN_INCORRECT, pkcs11.CKR_PIN_INVALID, pkcs11.CKR_PIN_LEN_RANGE, pkcs11.CKR_PIN_LOCKED} {
		t.Run(fmt.Sprintf("code-%#x", code), func(t *testing.T) {
			if !isRefusedPINError(fmt.Errorf("wrapped refusal: %w", pkcs11.Error(code))) {
				t.Fatalf("isRefusedPINError() = false for PKCS#11 code %#x", code)
			}
		})
	}
	if isRefusedPINError(errors.New("unrelated signing error")) {
		t.Fatal("isRefusedPINError() = true for unrelated error")
	}
}

func mustMarkerPath(t *testing.T, app *api, token keyring.Token) string {
	t.Helper()
	markerPath, err := app.refusedPINMarkerPath(token)
	if err != nil {
		t.Fatalf("refusedPINMarkerPath() error = %v", err)
	}
	return markerPath
}
