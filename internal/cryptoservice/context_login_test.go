package cryptoservice

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/ThalesGroup/crypto11"
	"github.com/miekg/pkcs11"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const contextLoginTestPIN = "sanitized-test-pin"

type contextLoginTestPKCS11 struct {
	calls         []string
	failures      map[string]error
	attributes    []*pkcs11.Attribute
	noObjects     bool
	findTemplate  []*pkcs11.Attribute
	requestedAttr uint
	signData      []byte
	signMechanism uint
	signKey       pkcs11.ObjectHandle
	loginPIN      string
	loginCalls    int
	closeCalls    int
	destroyCalls  int
	openSlot      uint
	openFlags     uint
}

func (c *contextLoginTestPKCS11) OpenSession(slotID uint, flags uint) (pkcs11.SessionHandle, error) {
	c.calls = append(c.calls, "OpenSession")
	c.openSlot = slotID
	c.openFlags = flags
	return 42, c.failures["OpenSession"]
}

func (c *contextLoginTestPKCS11) CloseSession(pkcs11.SessionHandle) error {
	c.calls = append(c.calls, "CloseSession")
	c.closeCalls++
	return c.failures["CloseSession"]
}

func (c *contextLoginTestPKCS11) FindObjectsInit(_ pkcs11.SessionHandle, template []*pkcs11.Attribute) error {
	c.calls = append(c.calls, "FindObjectsInit")
	c.findTemplate = template
	return c.failures["FindObjectsInit"]
}

func (c *contextLoginTestPKCS11) FindObjects(pkcs11.SessionHandle, int) ([]pkcs11.ObjectHandle, bool, error) {
	c.calls = append(c.calls, "FindObjects")
	if c.noObjects {
		return nil, false, c.failures["FindObjects"]
	}
	return []pkcs11.ObjectHandle{7}, false, c.failures["FindObjects"]
}

func (c *contextLoginTestPKCS11) FindObjectsFinal(pkcs11.SessionHandle) error {
	c.calls = append(c.calls, "FindObjectsFinal")
	return c.failures["FindObjectsFinal"]
}

func (c *contextLoginTestPKCS11) GetAttributeValue(_ pkcs11.SessionHandle, _ pkcs11.ObjectHandle, template []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
	c.calls = append(c.calls, "GetAttributeValue")
	c.requestedAttr = template[0].Type
	return c.attributes, c.failures["GetAttributeValue"]
}

func (c *contextLoginTestPKCS11) SignInit(_ pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
	c.calls = append(c.calls, "SignInit")
	c.signMechanism = mechanisms[0].Mechanism
	c.signKey = key
	return c.failures["SignInit"]
}

func (c *contextLoginTestPKCS11) Login(_ pkcs11.SessionHandle, userType uint, pin string) error {
	c.calls = append(c.calls, "Login")
	c.loginCalls++
	c.loginPIN = pin
	if userType != pkcs11.CKU_CONTEXT_SPECIFIC {
		return errors.New("unexpected login type")
	}
	return c.failures["Login"]
}

func (c *contextLoginTestPKCS11) Sign(_ pkcs11.SessionHandle, data []byte) ([]byte, error) {
	c.calls = append(c.calls, "Sign")
	c.signData = append([]byte(nil), data...)
	return []byte("hardware-signature"), c.failures["Sign"]
}

func (c *contextLoginTestPKCS11) Destroy() {
	c.calls = append(c.calls, "Destroy")
	c.destroyCalls++
}

type contextLoginTestCrypto11Signer struct {
	crypto11.SignerDecrypter
	signCalls int
	rand      io.Reader
	digest    []byte
	opts      crypto.SignerOpts
	signature []byte
	signErr   error
	onSign    func()
}

func (s *contextLoginTestCrypto11Signer) Public() crypto.PublicKey {
	return &rsa.PublicKey{}
}

func (s *contextLoginTestCrypto11Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signCalls++
	s.rand = rand
	s.digest = append([]byte(nil), digest...)
	s.opts = opts
	if s.onSign != nil {
		s.onSign()
	}
	if s.signature == nil {
		s.signature = []byte("crypto11-signature")
	}
	return s.signature, s.signErr
}

func (s *contextLoginTestCrypto11Signer) Decrypt(io.Reader, []byte, crypto.DecrypterOpts) ([]byte, error) {
	return nil, nil
}

func newContextLoginTestSigner(context *contextLoginTestPKCS11, crypto11Signer *contextLoginTestCrypto11Signer) *contextLoginSigner {
	return &contextLoginSigner{
		SignerDecrypter: crypto11.SignerDecrypter(crypto11Signer),
		modulePath:      "sanitized-pkcs11-module",
		slotID:          3,
		keyID:           []byte{1, 2, 3},
		pin:             contextLoginTestPIN,
		newContext: func(string) contextLoginPKCS11 {
			return context
		},
	}
}

func TestNewContextLoginSignerPreservesPKCS11InputsAndRejectsWrongDigestLength(t *testing.T) {
	const modulePath = "/sanitized/pkcs11-module"
	const pin = "sanitized-constructor-pin"
	cert := &model.Certificate{SlotId: 37, ObjId: []byte{0x12, 0x34, 0x56}}

	t.Run("preserves constructor inputs", func(t *testing.T) {
		context := &contextLoginTestPKCS11{
			attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
		}
		signer := newContextLoginSigner(&contextLoginTestCrypto11Signer{}, modulePath, cert, pin)
		var receivedModulePath string
		signer.newContext = func(path string) contextLoginPKCS11 {
			receivedModulePath = path
			return context
		}

		_, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x42}, crypto.SHA256.Size()), crypto.SHA256)
		if err != nil {
			t.Fatalf("Sign() error = %v", err)
		}
		if receivedModulePath != modulePath {
			t.Errorf("module path = %q, want %q", receivedModulePath, modulePath)
		}
		if context.openSlot != cert.SlotId {
			t.Errorf("OpenSession slot = %d, want %d", context.openSlot, cert.SlotId)
		}
		if context.openFlags != pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION {
			t.Errorf("OpenSession flags = %d, want %d", context.openFlags, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		}
		wantTemplate := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, cert.ObjId),
		}
		if !reflect.DeepEqual(context.findTemplate, wantTemplate) {
			t.Errorf("key search template = %#v, want %#v", context.findTemplate, wantTemplate)
		}
		if context.loginPIN != pin {
			t.Errorf("context login PIN = %q, want configured PIN", context.loginPIN)
		}
	})

	t.Run("rejects wrong digest length before login", func(t *testing.T) {
		context := &contextLoginTestPKCS11{
			attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
		}
		signer := newContextLoginSigner(&contextLoginTestCrypto11Signer{}, modulePath, cert, pin)
		signer.newContext = func(string) contextLoginPKCS11 { return context }

		_, err := signer.Sign(rand.Reader, []byte{0x42}, crypto.SHA256)
		if err == nil {
			t.Error("Sign() error = nil, want wrong digest length error")
		}
		if context.loginCalls != 0 {
			t.Errorf("context login calls = %d, want none", context.loginCalls)
		}
	})
}

func TestNewContextLoginPKCS11ReturnsNilForNilContext(t *testing.T) {
	var pkcs11Context *pkcs11.Ctx
	if context := newContextLoginPKCS11(pkcs11Context); context != nil {
		t.Fatalf("newContextLoginPKCS11() = %v, want nil", context)
	}
}

func TestContextLoginSignerSignsWithContextAuthentication(t *testing.T) {
	testCases := []struct {
		name   string
		hash   crypto.Hash
		prefix []byte
	}{
		{
			name:   "sha256",
			hash:   crypto.SHA256,
			prefix: []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
		},
		{
			name:   "sha384",
			hash:   crypto.SHA384,
			prefix: []byte{0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
		},
		{
			name:   "sha512",
			hash:   crypto.SHA512,
			prefix: []byte{0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{}
			signer := newContextLoginTestSigner(context, crypto11Signer)
			digest := bytes.Repeat([]byte{0x42}, testCase.hash.Size())

			signature, err := signer.Sign(rand.Reader, digest, testCase.hash)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if !bytes.Equal(signature, []byte("hardware-signature")) {
				t.Fatalf("Sign() = %q, want hardware signature", signature)
			}
			expectedDigestInfo := append([]byte(nil), testCase.prefix...)
			expectedDigestInfo = append(expectedDigestInfo, digest...)
			if !bytes.Equal(context.signData, expectedDigestInfo) {
				t.Fatalf("PKCS#11 Sign() data = %x, want DigestInfo prefix and digest", context.signData)
			}
			wantTemplate := []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_ID, []byte{1, 2, 3}),
			}
			if !reflect.DeepEqual(context.findTemplate, wantTemplate) {
				t.Fatalf("private-key lookup template = %v, want CKA_CLASS and CKA_ID 010203", context.findTemplate)
			}
			if context.requestedAttr != pkcs11.CKA_ALWAYS_AUTHENTICATE || context.signMechanism != pkcs11.CKM_RSA_PKCS || context.signKey != 7 {
				t.Fatalf("attribute/mechanism/key = %d/%d/%d, want ALWAYS_AUTHENTICATE/RSA_PKCS/7", context.requestedAttr, context.signMechanism, context.signKey)
			}
			if context.loginPIN != contextLoginTestPIN || context.loginCalls != 1 {
				t.Fatalf("context login = (%q, %d calls), want PIN once", context.loginPIN, context.loginCalls)
			}
			if !reflect.DeepEqual(context.calls, []string{"OpenSession", "FindObjectsInit", "FindObjects", "FindObjectsFinal", "GetAttributeValue", "SignInit", "Login", "Sign", "CloseSession", "Destroy"}) {
				t.Fatalf("PKCS#11 calls = %v, want SignInit -> Login -> Sign and cleanup", context.calls)
			}
		})
	}
}

func TestContextLoginSignerDelegatesWhenAttributeDoesNotRequireLogin(t *testing.T) {
	testCases := []struct {
		name       string
		attributes []*pkcs11.Attribute
		failure    error
	}{
		{
			name:       "false",
			attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{0}}},
		},
		{
			name:    "unknown attribute",
			failure: pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID),
		},
		{
			name: "empty attribute",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			context := &contextLoginTestPKCS11{attributes: testCase.attributes}
			if testCase.failure != nil {
				context.failures = map[string]error{"GetAttributeValue": testCase.failure}
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{}
			crypto11Signer.onSign = func() {
				if context.closeCalls != 1 || context.destroyCalls != 1 {
					t.Error("PKCS#11 session and context were not closed before crypto11 fallback")
				}
			}
			signer := newContextLoginTestSigner(context, crypto11Signer)
			digest := bytes.Repeat([]byte{0x24}, crypto.SHA256.Size())

			signature, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if !bytes.Equal(signature, []byte("crypto11-signature")) || crypto11Signer.signCalls != 1 {
				t.Fatalf("delegated signature = %q (%d calls), want crypto11 signature once", signature, crypto11Signer.signCalls)
			}
			if crypto11Signer.rand != rand.Reader || !bytes.Equal(crypto11Signer.digest, digest) || crypto11Signer.opts != crypto.SHA256 {
				t.Fatal("embedded crypto11 signer did not receive the original arguments")
			}
			if context.loginCalls != 0 || context.closeCalls != 1 || context.destroyCalls != 1 {
				t.Fatalf("login/cleanup calls = %d/%d/%d, want 0/1/1", context.loginCalls, context.closeCalls, context.destroyCalls)
			}
		})
	}
}

func TestContextLoginSignerDoesNotRetryRefusedPIN(t *testing.T) {
	pinError := errors.New("PIN refused")
	context := &contextLoginTestPKCS11{
		attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
		failures:   map[string]error{"Login": pinError},
	}
	signer := newContextLoginTestSigner(context, &contextLoginTestCrypto11Signer{})
	digest := bytes.Repeat([]byte{0x42}, crypto.SHA256.Size())

	_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	if !errors.Is(err, pinError) {
		t.Fatalf("Sign() error = %v, want PIN error in chain", err)
	}
	if context.loginCalls != 1 {
		t.Fatalf("context login calls = %d, want exactly one", context.loginCalls)
	}
	if strings.Contains(err.Error(), contextLoginTestPIN) {
		t.Fatal("Sign() error contains the PIN")
	}
	if context.closeCalls != 1 || context.destroyCalls != 1 {
		t.Fatalf("cleanup calls = %d/%d, want close/destroy once", context.closeCalls, context.destroyCalls)
	}
}

func TestContextLoginSignerClosesSessionOnErrors(t *testing.T) {
	stages := []string{"SignInit", "Login", "Sign"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			stageError := errors.New("injected PKCS#11 error")
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
				failures:   map[string]error{stage: stageError},
			}
			signer := newContextLoginTestSigner(context, &contextLoginTestCrypto11Signer{})
			digest := bytes.Repeat([]byte{0x42}, crypto.SHA256.Size())

			_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
			if !errors.Is(err, stageError) {
				t.Fatalf("Sign() error = %v, want injected error in chain", err)
			}
			if context.closeCalls != 1 || context.destroyCalls != 1 {
				t.Fatalf("cleanup calls = %d/%d, want close/destroy once", context.closeCalls, context.destroyCalls)
			}
		})
	}
}

func TestContextLoginSignerLogsCloseSessionErrorWithoutReplacingSignResult(t *testing.T) {
	closeError := errors.New("injected close error")
	signError := errors.New("injected signing error")
	originalLogger := log.Logger
	var logOutput bytes.Buffer
	log.Logger = zerolog.New(&logOutput)
	t.Cleanup(func() {
		log.Logger = originalLogger
	})

	for _, testCase := range []struct {
		name            string
		signError       error
		wantSignature   []byte
		wantError       error
		unexpectedError error
	}{
		{
			name:          "successful signing retains signature",
			wantSignature: []byte("hardware-signature"),
		},
		{
			name:            "signing error takes precedence",
			signError:       signError,
			wantError:       signError,
			unexpectedError: closeError,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			logOutput.Reset()
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
				failures:   map[string]error{"CloseSession": closeError, "Sign": testCase.signError},
			}
			signature, err := newContextLoginTestSigner(context, &contextLoginTestCrypto11Signer{}).Sign(
				rand.Reader,
				bytes.Repeat([]byte{0x42}, crypto.SHA256.Size()),
				crypto.SHA256,
			)
			if !bytes.Equal(signature, testCase.wantSignature) {
				t.Errorf("Sign() signature = %q, want %q", signature, testCase.wantSignature)
			}
			if testCase.wantError == nil && err != nil {
				t.Errorf("Sign() error = %v, want nil", err)
			} else if testCase.wantError != nil && !errors.Is(err, testCase.wantError) {
				t.Errorf("Sign() error = %v, want signing error in chain", err)
			}
			if testCase.unexpectedError != nil && errors.Is(err, testCase.unexpectedError) {
				t.Errorf("Sign() error = %v, unexpectedly includes close error", err)
			}
			if !strings.Contains(logOutput.String(), closeError.Error()) {
				t.Errorf("log output = %q, want close error logged", logOutput.String())
			}
		})
	}
}

func TestContextLoginSignerFallsBackWhenContextLoginIsNotRequired(t *testing.T) {
	for _, testCase := range []struct {
		name string
		opts crypto.SignerOpts
	}{
		{name: "PSS", opts: &rsa.PSSOptions{Hash: crypto.SHA256}},
		{name: "unknown hash", opts: crypto.Hash(0)},
		{name: "nil options"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{0}}},
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{}
			crypto11Signer.onSign = func() {
				if context.closeCalls != 1 || context.destroyCalls != 1 {
					t.Error("PKCS#11 session and context were not closed before crypto11 fallback")
				}
			}
			signer := newContextLoginTestSigner(context, crypto11Signer)

			signature, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x42}, crypto.SHA256.Size()), testCase.opts)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if !bytes.Equal(signature, []byte("crypto11-signature")) || crypto11Signer.signCalls != 1 {
				t.Fatalf("fallback signature = %q (%d calls), want crypto11 signature once", signature, crypto11Signer.signCalls)
			}
			if crypto11Signer.opts != testCase.opts || crypto11Signer.rand != rand.Reader {
				t.Fatal("embedded crypto11 signer did not receive the original arguments")
			}
			if context.closeCalls != 1 || context.destroyCalls != 1 {
				t.Fatalf("cleanup calls = %d/%d, want close/destroy once before fallback", context.closeCalls, context.destroyCalls)
			}
		})
	}
}

func TestContextLoginSignerFallsBackUnchangedBeforeContextLoginIsKnown(t *testing.T) {
	fallbackError := errors.New("crypto11 signing failure")
	fallbackSignature := []byte("fallback-signature")
	testCases := []struct {
		name                  string
		failure               string
		contextAbsent         bool
		noObjects             bool
		notAlwaysAuthenticate bool
	}{
		{name: "context unavailable", contextAbsent: true},
		{name: "session open failure", failure: "OpenSession"},
		{name: "object search initialization failure", failure: "FindObjectsInit"},
		{name: "object search failure", failure: "FindObjects"},
		{name: "object search finalization failure", failure: "FindObjectsFinal"},
		{name: "key not found", noObjects: true},
		{name: "attribute read failure", failure: "GetAttributeValue"},
		{name: "session close failure", failure: "CloseSession", notAlwaysAuthenticate: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			authenticateValue := byte(1)
			if testCase.notAlwaysAuthenticate {
				authenticateValue = 0
			}
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{authenticateValue}}},
				noObjects:  testCase.noObjects,
			}
			if testCase.failure != "" {
				context.failures = map[string]error{testCase.failure: errors.New("injected context failure")}
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{
				signature: fallbackSignature,
				signErr:   fallbackError,
			}
			crypto11Signer.onSign = func() {
				if testCase.contextAbsent {
					return
				}
				wantCloseCalls := 1
				if testCase.failure == "OpenSession" {
					wantCloseCalls = 0
				}
				if context.closeCalls != wantCloseCalls || context.destroyCalls != 1 {
					t.Errorf("cleanup before crypto11 fallback = %d/%d, want %d/1", context.closeCalls, context.destroyCalls, wantCloseCalls)
				}
			}
			signer := newContextLoginTestSigner(context, crypto11Signer)
			if testCase.contextAbsent {
				signer.newContext = func(string) contextLoginPKCS11 { return nil }
			}

			digest := bytes.Repeat([]byte{0x42}, crypto.SHA256.Size())
			opts := crypto.SHA256
			signature, err := signer.Sign(rand.Reader, digest, opts)
			if signature == nil || !bytes.Equal(signature, fallbackSignature) {
				t.Fatalf("Sign() signature = %q, want fallback signature", signature)
			}
			if err != fallbackError {
				t.Fatalf("Sign() error = %v, want unchanged crypto11 error %v", err, fallbackError)
			}
			if crypto11Signer.signCalls != 1 || crypto11Signer.rand != rand.Reader || !bytes.Equal(crypto11Signer.digest, digest) || crypto11Signer.opts != opts {
				t.Fatal("embedded crypto11 signer did not receive the original arguments exactly once")
			}
			if contextAbsent := testCase.contextAbsent; contextAbsent {
				if context.destroyCalls != 0 || context.closeCalls != 0 {
					t.Fatalf("cleanup for absent context = %d/%d, want 0/0", context.closeCalls, context.destroyCalls)
				}
			} else {
				wantCloseCalls := 1
				if testCase.failure == "OpenSession" {
					wantCloseCalls = 0
				}
				if context.closeCalls != wantCloseCalls || context.destroyCalls != 1 {
					t.Fatalf("cleanup calls = %d/%d, want %d/1", context.closeCalls, context.destroyCalls, wantCloseCalls)
				}
			}
		})
	}
}

func TestContextLoginSignerLogsFallbackCausesWithoutLoggingPIN(t *testing.T) {
	cause := errors.New("injected PKCS#11 probe failure")
	originalLogger := log.Logger
	var logOutput bytes.Buffer
	log.Logger = zerolog.New(&logOutput)
	t.Cleanup(func() {
		log.Logger = originalLogger
	})

	for _, testCase := range []struct {
		name         string
		failure      string
		failureError error
		attributes   []*pkcs11.Attribute
		noObjects    bool
		wantWarning  bool
	}{
		{name: "session open failure", failure: "OpenSession", failureError: cause, wantWarning: true},
		{name: "object search initialization failure", failure: "FindObjectsInit", failureError: cause, wantWarning: true},
		{name: "object search failure", failure: "FindObjects", failureError: cause, wantWarning: true},
		{name: "object search finalization failure", failure: "FindObjectsFinal", failureError: cause, wantWarning: true},
		{name: "attribute read failure", failure: "GetAttributeValue", failureError: cause, wantWarning: true},
		{name: "unknown attribute type", failure: "GetAttributeValue", failureError: pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)},
		{name: "attribute absent"},
		{name: "attribute false", attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{0}}}},
		{name: "key absent", noObjects: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			logOutput.Reset()
			context := &contextLoginTestPKCS11{
				attributes: testCase.attributes,
				noObjects:  testCase.noObjects,
			}
			if testCase.failure != "" {
				context.failures = map[string]error{testCase.failure: testCase.failureError}
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{}
			signer := newContextLoginTestSigner(context, crypto11Signer)

			_, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x42}, crypto.SHA256.Size()), crypto.SHA256)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if crypto11Signer.signCalls != 1 {
				t.Errorf("crypto11 Sign() calls = %d, want 1", crypto11Signer.signCalls)
			}
			logOutputText := logOutput.String()
			if testCase.wantWarning {
				if !strings.Contains(logOutputText, `"level":"warn"`) {
					t.Errorf("log output = %q, want warning level", logOutputText)
				}
				if !strings.Contains(logOutputText, cause.Error()) {
					t.Errorf("log output = %q, want probe cause", logOutputText)
				}
			} else {
				if logOutputText != "" {
					t.Errorf("log output = %q, want no log", logOutputText)
				}
			}
			if strings.Contains(logOutputText, contextLoginTestPIN) {
				t.Errorf("log output contains PIN: %q", logOutputText)
			}
		})
	}
}

func TestContextLoginSignerRejectsUnsupportedOptionsWhenContextLoginIsRequired(t *testing.T) {
	for _, testCase := range []struct {
		name string
		opts crypto.SignerOpts
	}{
		{name: "PSS", opts: &rsa.PSSOptions{Hash: crypto.SHA256}},
		{name: "unknown hash", opts: crypto.Hash(0)},
		{name: "nil options"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			context := &contextLoginTestPKCS11{
				attributes: []*pkcs11.Attribute{{Type: pkcs11.CKA_ALWAYS_AUTHENTICATE, Value: []byte{1}}},
			}
			crypto11Signer := &contextLoginTestCrypto11Signer{}
			signer := newContextLoginTestSigner(context, crypto11Signer)

			_, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x42}, crypto.SHA256.Size()), testCase.opts)
			if err == nil {
				t.Fatal("Sign() error = nil, want unsupported option error")
			}
			if crypto11Signer.signCalls != 0 || context.loginCalls != 0 || context.signMechanism != 0 {
				t.Fatal("unsupported options reached crypto11 Sign, SignInit, or context login")
			}
			if context.closeCalls != 1 || context.destroyCalls != 1 {
				t.Fatalf("cleanup calls = %d/%d, want close/destroy once", context.closeCalls, context.destroyCalls)
			}
		})
	}
}
