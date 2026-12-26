package tokenlogin

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/miekg/pkcs11"
)

const (
	testSlotID = uint(19)
	testPIN    = "not-a-real-pin"
)

func TestSignPDFUsesAuthorFirstAndRetriesOnlyNotLoggedIn(t *testing.T) {
	t.Run("author success is passed through", func(t *testing.T) {
		author := &testCryptoService{signedPDF: []byte("author-signed")}
		service := New(author, "test-module")
		service.newPKCS11 = func(string) pkcs11Context {
			t.Fatal("created a token context after author success")
			return nil
		}

		got, err := service.SignPDF(nil, nil, nil, nil, testPIN)
		if err != nil || !bytes.Equal(got, author.signedPDF) || author.signCalls != 1 {
			t.Fatalf("SignPDF() = %q, %v; author calls = %d", got, err, author.signCalls)
		}
	})

	for _, testCase := range []struct {
		name string
		code pkcs11.Error
	}{
		{name: "incorrect PIN", code: pkcs11.CKR_PIN_INCORRECT},
		{name: "locked PIN", code: pkcs11.CKR_PIN_LOCKED},
	} {
		t.Run(testCase.name+" does not retry", func(t *testing.T) {
			authorError := fmt.Errorf("author login: %w", testCase.code)
			author := &testCryptoService{signErr: authorError}
			service := New(author, "test-module")
			service.newPKCS11 = func(string) pkcs11Context {
				t.Fatal("retried a refused PIN")
				return nil
			}

			_, err := service.SignPDF(nil, nil, nil, nil, testPIN)
			if err != authorError || author.signCalls != 1 {
				t.Fatalf("SignPDF() error = %v; author calls = %d", err, author.signCalls)
			}
		})
	}

	t.Run("other author error is returned unchanged", func(t *testing.T) {
		authorError := errors.New("non-login error")
		author := &testCryptoService{signErr: authorError}
		service := New(author, "test-module")

		got, err := service.SignPDF(nil, nil, nil, nil, testPIN)
		if err != authorError || got != nil || author.signCalls != 1 {
			t.Fatalf("SignPDF() = %q, %v; author calls = %d", got, err, author.signCalls)
		}
	})
}

func TestTokenSignerRejectsUnsupportedHashBeforeCreatingContext(t *testing.T) {
	createdContexts := 0
	fakeToken := &fakePKCS11{failures: map[string]error{"Initialize": errors.New("unexpected PKCS#11 call")}}
	signer := &tokenSigner{newPKCS11: func(string) pkcs11Context {
		createdContexts++
		return fakeToken
	}}

	_, err := signer.Sign(rand.Reader, make([]byte, crypto.SHA1.Size()), crypto.SHA1)
	if !errors.Is(err, errUnsupportedHash) || createdContexts != 0 {
		t.Fatalf("Sign() error = %v; created contexts = %d", err, createdContexts)
	}
	_, err = signer.Sign(rand.Reader, make([]byte, crypto.SHA256.Size()-1), crypto.SHA256)
	if !errors.Is(err, errUnsupportedHash) || createdContexts != 0 {
		t.Fatalf("wrong-sized digest error = %v; created contexts = %d", err, createdContexts)
	}
	_, err = signer.Sign(rand.Reader, make([]byte, crypto.SHA256.Size()), crypto.SHA512)
	if !errors.Is(err, errUnsupportedHash) || createdContexts != 0 || len(fakeToken.calls) != 0 {
		t.Fatalf("SHA-512 error = %v; created contexts = %d; PKCS#11 calls = %v", err, createdContexts, fakeToken.calls)
	}
}

func TestNewHandlesUnavailablePKCS11Library(t *testing.T) {
	service := New(nil, "/nonexistent.so")
	signer := &tokenSigner{newPKCS11: service.newPKCS11}
	digest := make([]byte, crypto.SHA256.Size())

	_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	if !errors.Is(err, errPKCS11Unavailable) {
		t.Fatalf("Sign() error = %v; want unavailable PKCS#11 library", err)
	}
}

func TestTokenSignerCleansUpEveryFailure(t *testing.T) {
	failure := errors.New("fake token failure")
	cases := []struct {
		name            string
		failAt          string
		sessionOpened   bool
		loggedIn        bool
		returnNoKeys    bool
		expectedCleanup []string
	}{
		{name: "initialize", failAt: "Initialize", expectedCleanup: []string{"Destroy"}},
		{name: "open session", failAt: "OpenSession", expectedCleanup: []string{"Finalize", "Destroy"}},
		{name: "user login", failAt: "Login:1", sessionOpened: true, expectedCleanup: []string{"CloseSession:17", "Finalize", "Destroy"}},
		{name: "find init", failAt: "FindObjectsInit", sessionOpened: true, loggedIn: true},
		{name: "find objects", failAt: "FindObjects", sessionOpened: true, loggedIn: true},
		{name: "find final", failAt: "FindObjectsFinal", sessionOpened: true, loggedIn: true},
		{name: "missing key", sessionOpened: true, loggedIn: true, returnNoKeys: true},
		{name: "sign init", failAt: "SignInit", sessionOpened: true, loggedIn: true},
		{name: "context login", failAt: "Login:2", sessionOpened: true, loggedIn: true},
		{name: "sign", failAt: "Sign", sessionOpened: true, loggedIn: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			testFailure := failure
			if testCase.failAt == "Login:1" {
				testFailure = pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)
			}
			fakeToken := &fakePKCS11{failures: map[string]error{testCase.failAt: testFailure}, returnNoKeys: testCase.returnNoKeys}
			signer := newTestTokenSigner(fakeToken, nil)
			_, err := signer.Sign(rand.Reader, make([]byte, crypto.SHA256.Size()), crypto.SHA256)
			if testCase.returnNoKeys {
				if !errors.Is(err, errPrivateKeyNotFound) {
					t.Fatalf("Sign() error = %v; want missing-key error", err)
				}
			} else if !errors.Is(err, testFailure) {
				t.Fatalf("Sign() error = %v; want token failure", err)
			}
			if strings.Contains(err.Error(), testPIN) {
				t.Fatalf("PIN leaked in error: %v", err)
			}
			if testCase.failAt == "Login:1" && fakeToken.loginCalls != 1 {
				t.Fatalf("refused PIN was sent %d times", fakeToken.loginCalls)
			}
			if testCase.loggedIn {
				testCase.expectedCleanup = []string{"Logout:17", "CloseSession:17", "Finalize", "Destroy"}
			} else if testCase.sessionOpened && testCase.failAt != "Login:1" {
				testCase.expectedCleanup = []string{"CloseSession:17", "Finalize", "Destroy"}
			}
			assertCalls(t, fakeToken.calls[len(fakeToken.calls)-len(testCase.expectedCleanup):], testCase.expectedCleanup)
			for _, call := range fakeToken.calls {
				if strings.Contains(call, ":") && !strings.HasSuffix(call, ":17") {
					t.Fatalf("session call %q did not use the opened session", call)
				}
			}
		})
	}
}

func TestTokenSignerPreservesSignatureWhenCleanupFails(t *testing.T) {
	for _, cleanup := range []string{"Logout", "CloseSession", "Finalize"} {
		t.Run(cleanup, func(t *testing.T) {
			fakeToken := &fakePKCS11{failures: map[string]error{cleanup: errors.New("cleanup failure")}}
			signer := newTestTokenSigner(fakeToken, nil)

			signature, err := signer.Sign(rand.Reader, make([]byte, crypto.SHA256.Size()), crypto.SHA256)
			if err != nil || !bytes.Equal(signature, []byte("test-signature")) {
				t.Fatalf("Sign() = %q, %v; cleanup error must not discard signature", signature, err)
			}
		})
	}
}

func newTestTokenSigner(fakeToken *fakePKCS11, certificate *x509.Certificate) *tokenSigner {
	return &tokenSigner{
		pkcs11Lib:   "test-module",
		newPKCS11:   func(string) pkcs11Context { return fakeToken },
		slotID:      testSlotID,
		keyID:       []byte("key-id"),
		certificate: certificate,
		pin:         testPIN,
	}
}

func assertCalls(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v; want %v", got, want)
	}
}

type testCryptoService struct {
	model.CryptoService
	signedPDF   []byte
	signErr     error
	signCalls   int
	signStarted chan struct{}
	signRelease chan struct{}
	listStarted chan struct{}
	listRelease chan struct{}
}

func (s *testCryptoService) ListHardwareCertificates() ([]*model.Certificate, error) {
	signalAndWait(s.listStarted, s.listRelease)
	return nil, nil
}

func (s *testCryptoService) SignPDF([]byte, *model.StampImage, *model.SignatureInfo, *model.Certificate, string) ([]byte, error) {
	s.signCalls++
	signalAndWait(s.signStarted, s.signRelease)
	return s.signedPDF, s.signErr
}

func signalAndWait(started, release chan struct{}) {
	if started != nil {
		started <- struct{}{}
		<-release
	}
}

type fakePKCS11 struct {
	calls        []string
	failures     map[string]error
	privateKey   *rsa.PrivateKey
	loginCalls   int
	returnNoKeys bool
}

func (p *fakePKCS11) call(name string) error {
	p.calls = append(p.calls, name)
	return p.failures[name]
}

func (p *fakePKCS11) callWithSession(name string, session pkcs11.SessionHandle) error {
	callName := name + ":" + strconv.FormatUint(uint64(session), 10)
	p.calls = append(p.calls, callName)
	return p.failures[name]
}

func (p *fakePKCS11) Initialize(...pkcs11.InitializeOption) error { return p.call("Initialize") }

func (p *fakePKCS11) OpenSession(slotID uint, flags uint) (pkcs11.SessionHandle, error) {
	return 17, p.call("OpenSession")
}

func (p *fakePKCS11) Login(session pkcs11.SessionHandle, userType uint, pin string) error {
	p.loginCalls++
	return p.callWithSession("Login:"+fmt.Sprint(userType), session)
}

func (p *fakePKCS11) FindObjectsInit(session pkcs11.SessionHandle, template []*pkcs11.Attribute) error {
	return p.callWithSession("FindObjectsInit", session)
}

func (p *fakePKCS11) FindObjects(session pkcs11.SessionHandle, maxObjects int) ([]pkcs11.ObjectHandle, bool, error) {
	if err := p.callWithSession("FindObjects", session); err != nil {
		return nil, false, err
	}
	if p.returnNoKeys {
		return nil, false, nil
	}
	return []pkcs11.ObjectHandle{42}, false, nil
}

func (p *fakePKCS11) FindObjectsFinal(session pkcs11.SessionHandle) error {
	return p.callWithSession("FindObjectsFinal", session)
}

func (p *fakePKCS11) SignInit(session pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
	return p.callWithSession("SignInit", session)
}

func (p *fakePKCS11) Sign(session pkcs11.SessionHandle, message []byte) ([]byte, error) {
	if err := p.callWithSession("Sign", session); err != nil {
		return nil, err
	}
	if p.privateKey == nil {
		return []byte("test-signature"), nil
	}
	return rsa.SignPKCS1v15(rand.Reader, p.privateKey, 0, message)
}

func (p *fakePKCS11) Logout(session pkcs11.SessionHandle) error {
	return p.callWithSession("Logout", session)
}

func (p *fakePKCS11) CloseSession(session pkcs11.SessionHandle) error {
	return p.callWithSession("CloseSession", session)
}

func (p *fakePKCS11) Finalize() error { return p.call("Finalize") }

func (p *fakePKCS11) Destroy() { p.calls = append(p.calls, "Destroy") }
