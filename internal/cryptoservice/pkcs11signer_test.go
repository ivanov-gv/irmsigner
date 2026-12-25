package cryptoservice

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	correctPIN  = "correct-test-pin"
	wrongPIN    = "wrong-test-pin"
	testSlot    = uint(7)
	testKeyID   = "test-key-id"
	testSession = pkcs11.SessionHandle(1)
	testKey     = pkcs11.ObjectHandle(42)
	testMessage = "qualified signature test document"
	// 1x1 transparent PNG
	testPNGData = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)

var (
	setupCalls = []string{
		"Initialize", "OpenSession", "Login(USER)",
		"FindObjectsInit", "FindObjects", "FindObjectsFinal", "GetAttributeValue",
	}
	teardownCalls           = []string{"Logout", "CloseSession", "Finalize", "Destroy"}
	signWithContextCalls    = []string{"SignInit", "Login(CONTEXT)", "Sign"}
	signWithoutContextCalls = []string{"SignInit", "Sign"}
)

// fakePKCS11 records call order, requires finished object searches, and rejects
// C_Sign with CKR_USER_NOT_LOGGED_IN when a required context login is missing.
type fakePKCS11 struct {
	t *testing.T

	key                 *rsa.PrivateKey
	alwaysAuthenticate  *bool // nil means CKA_ALWAYS_AUTHENTICATE is unknown
	attributeErr        error
	initializeErr       error
	contextLoginErr     error
	userAlreadyLoggedIn bool
	keyFound            bool

	activeContexts      *atomic.Int32
	initializedContexts *atomic.Int32
	signEntered         chan struct{}
	releaseSign         <-chan struct{}

	calls                []string
	initialized          bool
	finalized            bool
	destroyed            bool
	sessionOpen          bool
	loggedIn             bool
	contextLoggedIn      bool
	searchOpen           bool
	signInitDone         bool
	userLoginAttempts    int
	contextLoginAttempts int
}

func newFakePKCS11(t *testing.T, key *rsa.PrivateKey, alwaysAuthenticate bool) *fakePKCS11 {
	t.Helper()
	return &fakePKCS11{
		t:                  t,
		key:                key,
		alwaysAuthenticate: &alwaysAuthenticate,
		keyFound:           true,
	}
}

func (f *fakePKCS11) recordCall(name string) {
	if f.destroyed {
		f.t.Errorf("%s called after Destroy", name)
	}
	f.calls = append(f.calls, name)
}

func (f *fakePKCS11) Initialize(_ ...pkcs11.InitializeOption) error {
	if f.initialized {
		f.t.Errorf("Initialize called more than once")
	}
	f.recordCall("Initialize")
	if f.initializeErr != nil {
		return f.initializeErr
	}
	if f.activeContexts != nil {
		if concurrentCount := f.activeContexts.Add(1); concurrentCount != 1 {
			f.t.Errorf("PKCS#11 library initialized concurrently by %d contexts", concurrentCount)
		}
	}
	if f.initializedContexts != nil {
		f.initializedContexts.Add(1)
	}
	f.initialized = true
	return nil
}

func (f *fakePKCS11) Finalize() error {
	if !f.initialized || f.finalized || f.sessionOpen {
		f.t.Errorf("Finalize called out of order (initialized=%v finalized=%v sessionOpen=%v)",
			f.initialized, f.finalized, f.sessionOpen)
	}
	f.finalized = true
	f.recordCall("Finalize")
	if f.activeContexts != nil {
		f.activeContexts.Add(-1)
	}
	return nil
}

func (f *fakePKCS11) Destroy() {
	if (!f.finalized && f.initializeErr == nil) || f.destroyed {
		f.t.Errorf("Destroy called out of order")
	}
	f.recordCall("Destroy")
	f.destroyed = true
}

func (f *fakePKCS11) OpenSession(slot uint, flags uint) (pkcs11.SessionHandle, error) {
	const requiredFlags = uint(pkcs11.CKF_SERIAL_SESSION | pkcs11.CKF_RW_SESSION)
	if !f.initialized || f.sessionOpen || slot != testSlot || flags&requiredFlags != requiredFlags {
		f.t.Errorf("OpenSession invalid call: initialized=%v sessionOpen=%v slot=%d flags=%#x",
			f.initialized, f.sessionOpen, slot, flags)
	}
	f.sessionOpen = true
	f.recordCall("OpenSession")
	return testSession, nil
}

func (f *fakePKCS11) CloseSession(session pkcs11.SessionHandle) error {
	if !f.sessionOpen || session != testSession || f.searchOpen {
		f.t.Errorf("CloseSession invalid state: sessionOpen=%v searchOpen=%v", f.sessionOpen, f.searchOpen)
	}
	f.sessionOpen = false
	f.recordCall("CloseSession")
	return nil
}

func (f *fakePKCS11) Login(session pkcs11.SessionHandle, userType uint, pin string) error {
	if !f.sessionOpen || session != testSession {
		f.t.Errorf("Login called without the open session")
	}
	switch userType {
	case pkcs11.CKU_USER:
		if f.loggedIn || f.searchOpen || f.signInitDone {
			f.t.Errorf("Login(CKU_USER) called out of order")
		}
		f.userLoginAttempts++
		if f.userLoginAttempts > 1 {
			f.t.Errorf("Login(CKU_USER) attempted %d times, want 1", f.userLoginAttempts)
		}
		f.recordCall("Login(USER)")
		if f.userAlreadyLoggedIn {
			f.loggedIn = true
			return pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)
		}
		if pin != correctPIN {
			return pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)
		}
		f.loggedIn = true
		return nil
	case pkcs11.CKU_CONTEXT_SPECIFIC:
		if !f.loggedIn || !f.signInitDone || f.contextLoggedIn {
			f.t.Errorf("Login(CKU_CONTEXT_SPECIFIC) called out of order")
		}
		f.contextLoginAttempts++
		f.recordCall("Login(CONTEXT)")
		if f.contextLoginErr != nil {
			return f.contextLoginErr
		}
		if pin != correctPIN {
			return pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)
		}
		f.contextLoggedIn = true
		return nil
	default:
		f.t.Errorf("Login called with unexpected user type '%d'", userType)
		return pkcs11.Error(pkcs11.CKR_USER_TYPE_INVALID)
	}
}

func (f *fakePKCS11) Logout(session pkcs11.SessionHandle) error {
	if !f.sessionOpen || session != testSession || f.searchOpen {
		f.t.Errorf("Logout invalid state: sessionOpen=%v searchOpen=%v", f.sessionOpen, f.searchOpen)
	}
	f.recordCall("Logout")
	if !f.loggedIn {
		return pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)
	}
	f.loggedIn = false
	f.contextLoggedIn = false
	f.signInitDone = false
	return nil
}

func (f *fakePKCS11) FindObjectsInit(session pkcs11.SessionHandle, attributes []*pkcs11.Attribute) error {
	if !f.loggedIn || f.searchOpen || session != testSession {
		f.t.Errorf("FindObjectsInit called out of order")
	}
	classAttribute := pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY)
	idAttribute := pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(testKeyID))
	var gotClass, gotID []byte
	for _, attribute := range attributes {
		switch attribute.Type {
		case pkcs11.CKA_CLASS:
			gotClass = attribute.Value
		case pkcs11.CKA_ID:
			gotID = attribute.Value
		}
	}
	if !bytes.Equal(gotClass, classAttribute.Value) || !bytes.Equal(gotID, idAttribute.Value) {
		f.t.Errorf("FindObjectsInit attributes: class=%x (want %x), id=%x (want %x)",
			gotClass, classAttribute.Value, gotID, idAttribute.Value)
	}
	f.searchOpen = true
	f.recordCall("FindObjectsInit")
	return nil
}

func (f *fakePKCS11) FindObjects(session pkcs11.SessionHandle, maxCount int) ([]pkcs11.ObjectHandle, bool, error) {
	if !f.searchOpen || session != testSession || maxCount < 1 {
		f.t.Errorf("FindObjects called out of order")
	}
	f.recordCall("FindObjects")
	if !f.keyFound {
		return nil, false, nil
	}
	return []pkcs11.ObjectHandle{testKey}, false, nil
}

func (f *fakePKCS11) FindObjectsFinal(session pkcs11.SessionHandle) error {
	if !f.searchOpen || session != testSession {
		f.t.Errorf("FindObjectsFinal called out of order")
	}
	f.searchOpen = false
	f.recordCall("FindObjectsFinal")
	return nil
}

func (f *fakePKCS11) GetAttributeValue(session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attributes []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
	if !f.loggedIn || f.searchOpen || session != testSession || object != testKey ||
		len(attributes) != 1 || attributes[0].Type != pkcs11.CKA_ALWAYS_AUTHENTICATE {
		f.t.Errorf("GetAttributeValue invalid call: loggedIn=%v searchOpen=%v session=%d object=%d attributes=%v",
			f.loggedIn, f.searchOpen, session, object, attributes)
	}
	f.recordCall("GetAttributeValue")
	if f.attributeErr != nil {
		return nil, f.attributeErr
	}
	if f.alwaysAuthenticate == nil {
		return nil, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)
	}
	return []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_AUTHENTICATE, *f.alwaysAuthenticate)}, nil
}

func (f *fakePKCS11) SignInit(session pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, object pkcs11.ObjectHandle) error {
	if !f.loggedIn || f.searchOpen || session != testSession || object != testKey ||
		len(mechanisms) != 1 || mechanisms[0].Mechanism != pkcs11.CKM_RSA_PKCS {
		f.t.Errorf("SignInit invalid call: loggedIn=%v searchOpen=%v session=%d object=%d mechanisms=%v",
			f.loggedIn, f.searchOpen, session, object, mechanisms)
	}
	f.signInitDone = true
	f.contextLoggedIn = false
	f.recordCall("SignInit")
	return nil
}

func (f *fakePKCS11) Sign(session pkcs11.SessionHandle, message []byte) ([]byte, error) {
	if !f.signInitDone || session != testSession {
		f.t.Errorf("Sign called out of order")
	}
	f.recordCall("Sign")
	if f.signEntered != nil {
		close(f.signEntered)
		<-f.releaseSign
	}
	if f.alwaysAuthenticate != nil && *f.alwaysAuthenticate && !f.contextLoggedIn {
		return nil, pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)
	}
	return rsa.SignPKCS1v15(nil, f.key, 0, message)
}

func (f *fakePKCS11) assertCalls(t *testing.T, expectedCalls []string) {
	t.Helper()
	if !slices.Equal(f.calls, expectedCalls) {
		t.Errorf("PKCS#11 call order:\n got: %v\nwant: %v", f.calls, expectedCalls)
	}
}

func (f *fakePKCS11) assertCleanedUp(t *testing.T) {
	t.Helper()
	wantFinalized := f.initializeErr == nil
	if f.sessionOpen || f.searchOpen || !f.destroyed || f.finalized != wantFinalized {
		t.Errorf("PKCS#11 context not cleaned up: sessionOpen=%v searchOpen=%v finalized=%v destroyed=%v",
			f.sessionOpen, f.searchOpen, f.finalized, f.destroyed)
	}
}

func newTestCryptoservice(fake pkcs11Context) *cryptoservice {
	return &cryptoservice{
		cfg:       &model.Config{Pkcs11Lib: "/nonexistent/libtest.so"},
		newPKCS11: func(string) pkcs11Context { return fake },
	}
}

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return key
}

func newTestCertificate(publicKey crypto.PublicKey) *model.Certificate {
	return &model.Certificate{
		X509Cert: &x509.Certificate{PublicKey: publicKey},
		SlotId:   testSlot,
		ObjId:    []byte(testKeyID),
	}
}

func newTestSignedCertificate(t *testing.T, key *rsa.PrivateKey) *model.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test signer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		PublicKey:             &key.PublicKey,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	parsedCertificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	certificate := newTestCertificate(&key.PublicKey)
	certificate.X509Cert = parsedCertificate
	return certificate
}

func newTestSigner(t *testing.T, fake pkcs11Context, key *rsa.PrivateKey) *pkcs11Signer {
	t.Helper()
	service := newTestCryptoservice(fake)
	certificate := newTestCertificate(&key.PublicKey)
	signer, err := service.getSigner(certificate, correctPIN)
	if err != nil {
		t.Fatalf("getSigner: %v", err)
	}
	return signer
}

func closeSigner(t *testing.T, signer *pkcs11Signer) {
	t.Helper()
	if err := signer.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func signAndVerify(t *testing.T, signer *pkcs11Signer, key *rsa.PrivateKey, hash crypto.Hash) {
	t.Helper()
	digest := digestFor(t, hash)
	signature, err := signer.Sign(rand.Reader, digest, hash)
	if err != nil {
		t.Fatalf("Sign [hash='%s']: %v", hash, err)
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, hash, digest, signature); err != nil {
		t.Errorf("rsa.VerifyPKCS1v15 [hash='%s']: %v", hash, err)
	}
}

func digestFor(t *testing.T, hash crypto.Hash) []byte {
	t.Helper()
	hasher := hash.New()
	if _, err := hasher.Write([]byte(testMessage)); err != nil {
		t.Fatalf("%s.Write: %v", hash, err)
	}
	return hasher.Sum(nil)
}

func assertNoPIN(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	message := err.Error()
	if strings.Contains(message, correctPIN) || strings.Contains(message, wrongPIN) {
		t.Errorf("error contains a PIN: %v", err)
	}
}

func buildTestPDFBytes() []byte {
	var buffer bytes.Buffer
	buffer.WriteString("%PDF-1.4\n")
	objects := []string{
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
		"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
		"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
	}
	offsets := make([]int, 0, len(objects))
	for _, objectText := range objects {
		offsets = append(offsets, buffer.Len())
		buffer.WriteString(objectText)
	}
	xrefOffset := buffer.Len()
	objectCount := len(objects) + 1
	fmt.Fprintf(&buffer, "xref\n0 %d\n0000000000 65535 f \n", objectCount)
	for _, offset := range offsets {
		fmt.Fprintf(&buffer, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&buffer, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", objectCount, xrefOffset)
	return buffer.Bytes()
}

func TestGetSignerAlwaysAuthenticateAttribute(t *testing.T) {
	key := newTestRSAKey(t)
	trueValue, falseValue := true, false
	cases := []struct {
		name              string
		attribute         *bool // nil means CKR_ATTRIBUTE_TYPE_INVALID
		wantSignCalls     []string
		wantContextLogins int
	}{
		{"true", &trueValue, signWithContextCalls, 1},
		{"false", &falseValue, signWithoutContextCalls, 0},
		{"unknown", nil, signWithoutContextCalls, 0},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fake := newFakePKCS11(t, key, false)
			fake.alwaysAuthenticate = testCase.attribute
			signer := newTestSigner(t, fake, key)
			if signer.Public() != &key.PublicKey {
				t.Errorf("Public(): got %v, want the certificate's RSA public key", signer.Public())
			}
			signAndVerify(t, signer, key, crypto.SHA256)
			closeSigner(t, signer)
			expectedCalls := slices.Concat(setupCalls, testCase.wantSignCalls, teardownCalls)
			fake.assertCalls(t, expectedCalls)
			if fake.contextLoginAttempts != testCase.wantContextLogins {
				t.Errorf("context login attempts: got %d, want %d", fake.contextLoginAttempts, testCase.wantContextLogins)
			}
			fake.assertCleanedUp(t)
		})
	}
}

func TestSignerConsecutiveSignatures(t *testing.T) {
	key := newTestRSAKey(t)
	fake := newFakePKCS11(t, key, true)
	signer := newTestSigner(t, fake, key)

	hashes := []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
	for _, hash := range hashes {
		signAndVerify(t, signer, key, hash)
	}
	closeSigner(t, signer)
	expectedCalls := slices.Concat(setupCalls,
		signWithContextCalls, signWithContextCalls, signWithContextCalls, teardownCalls)
	fake.assertCalls(t, expectedCalls)
	if fake.contextLoginAttempts != len(hashes) {
		t.Errorf("context login attempts: got %d, want %d", fake.contextLoginAttempts, len(hashes))
	}
	fake.assertCleanedUp(t)
}

func TestGetSignerUserAlreadyLoggedIn(t *testing.T) {
	key := newTestRSAKey(t)
	fake := newFakePKCS11(t, key, true)
	fake.userAlreadyLoggedIn = true
	signer := newTestSigner(t, fake, key)
	signAndVerify(t, signer, key, crypto.SHA256)
	closeSigner(t, signer)
	if fake.userLoginAttempts != 1 {
		t.Errorf("user login attempts: got %d, want 1", fake.userLoginAttempts)
	}
	expectedCalls := slices.Concat(setupCalls, signWithContextCalls, []string{"CloseSession", "Finalize", "Destroy"})
	fake.assertCalls(t, expectedCalls)
	fake.assertCleanedUp(t)
}

func TestSignerWrongContextPIN(t *testing.T) {
	key := newTestRSAKey(t)
	fake := newFakePKCS11(t, key, true)
	fake.contextLoginErr = pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)
	signer := newTestSigner(t, fake, key)
	digest := digestFor(t, crypto.SHA256)

	_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	if err == nil {
		t.Fatal("Sign succeeded with a refused signature PIN")
	}
	if !errors.Is(err, ErrSignaturePINRefused) || !errors.Is(err, pkcs11.Error(pkcs11.CKR_PIN_INCORRECT)) {
		t.Errorf("Sign error: got %v, want ErrSignaturePINRefused and CKR_PIN_INCORRECT", err)
	}
	lowerMessage := strings.ToLower(err.Error())
	if !strings.Contains(lowerMessage, "signature pin was refused") {
		t.Errorf("Sign error: got %q, want it to say the signature PIN was refused", err.Error())
	}
	assertNoPIN(t, err)
	expectedCalls := slices.Concat(setupCalls, []string{"SignInit", "Login(CONTEXT)"}, teardownCalls)
	if fake.contextLoginAttempts != 1 {
		t.Errorf("context login attempts: got %d, want 1", fake.contextLoginAttempts)
	}
	fake.assertCalls(t, expectedCalls)
	fake.assertCleanedUp(t)

	// A refused context PIN closes the signer: Sign after Close must fail without PKCS#11 calls.
	_, err = signer.Sign(rand.Reader, digest, crypto.SHA256)
	if !errors.Is(err, ErrSignerClosed) {
		t.Errorf("Sign after Close: got %v, want %v", err, ErrSignerClosed)
	}
	assertNoPIN(t, err)
	if fake.contextLoginAttempts != 1 {
		t.Errorf("context login attempts after Close: got %d, want 1", fake.contextLoginAttempts)
	}
	fake.assertCalls(t, expectedCalls)
	fake.assertCleanedUp(t)
}

func TestGetSignerErrors(t *testing.T) {
	rsaKey := newTestRSAKey(t)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	deviceErr := pkcs11.Error(pkcs11.CKR_DEVICE_ERROR)
	wrongPinCalls := []string{"Initialize", "OpenSession", "Login(USER)", "CloseSession", "Finalize", "Destroy"}
	cases := []struct {
		name      string
		publicKey crypto.PublicKey
		pin       string
		configure func(*fakePKCS11)
		wantErr   error
		wantCalls []string
	}{
		{"empty password", &rsaKey.PublicKey, "", nil, model.ErrPasswordRequired, nil},
		{"non-RSA public key", &ecdsaKey.PublicKey, correctPIN, nil, ErrUnsupportedKeyType, nil},
		{"initialize error", &rsaKey.PublicKey, correctPIN, func(f *fakePKCS11) { f.initializeErr = deviceErr }, deviceErr, []string{"Initialize", "Destroy"}},
		{"wrong user PIN", &rsaKey.PublicKey, wrongPIN, nil, pkcs11.Error(pkcs11.CKR_PIN_INCORRECT), wrongPinCalls},
		{"key not found", &rsaKey.PublicKey, correctPIN, func(f *fakePKCS11) { f.keyFound = false }, model.ErrNotFound, slices.Concat(setupCalls[:6], teardownCalls)},
		{"attribute error", &rsaKey.PublicKey, correctPIN, func(f *fakePKCS11) { f.attributeErr = deviceErr }, deviceErr, slices.Concat(setupCalls, teardownCalls)},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fake := newFakePKCS11(t, rsaKey, true)
			if testCase.configure != nil {
				testCase.configure(fake)
			}
			service := newTestCryptoservice(fake)
			certificate := newTestCertificate(testCase.publicKey)
			_, err := service.getSigner(certificate, testCase.pin)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("getSigner error: got %v, want %v", err, testCase.wantErr)
			}
			assertNoPIN(t, err)
			wantUserLogins := 0
			if slices.Contains(testCase.wantCalls, "Login(USER)") {
				wantUserLogins = 1
			}
			if fake.userLoginAttempts != wantUserLogins {
				t.Errorf("user login attempts: got %d, want %d", fake.userLoginAttempts, wantUserLogins)
			}
			fake.assertCalls(t, testCase.wantCalls)
			if len(testCase.wantCalls) > 0 {
				fake.assertCleanedUp(t)
			}
		})
	}
}

func TestSignerRejectsInvalidSignArguments(t *testing.T) {
	key := newTestRSAKey(t)
	expectedCalls := slices.Concat(setupCalls, teardownCalls)
	pssOptions := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	cases := []struct {
		name    string
		opts    crypto.SignerOpts
		digest  []byte
		wantErr error
	}{
		{"SHA1", crypto.SHA1, make([]byte, 20), ErrUnsupportedHash},
		{"zero hash", crypto.Hash(0), make([]byte, 32), ErrUnsupportedHash},
		{"nil options", nil, make([]byte, 32), ErrUnsupportedHash},
		{"PSS options", pssOptions, make([]byte, 32), ErrUnsupportedSignatureOpts},
		{"wrong digest length", crypto.SHA256, make([]byte, 31), ErrInvalidDigestLength},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fake := newFakePKCS11(t, key, true)
			signer := newTestSigner(t, fake, key)
			_, err := signer.Sign(rand.Reader, testCase.digest, testCase.opts)
			if !errors.Is(err, testCase.wantErr) {
				t.Errorf("Sign [case='%s']: got %v, want %v", testCase.name, err, testCase.wantErr)
			}
			assertNoPIN(t, err)
			closeSigner(t, signer)
			fake.assertCalls(t, expectedCalls)
			fake.assertCleanedUp(t)
		})
	}
}

func TestSignPDFSerializesPKCS11Use(t *testing.T) {
	key := newTestRSAKey(t)
	certificate := newTestSignedCertificate(t, key)
	var activeContexts, initializedContexts atomic.Int32
	firstEnteredSign := make(chan struct{})
	releaseFirstSign := make(chan struct{})

	newSharedFake := func(entered chan struct{}, release <-chan struct{}) *fakePKCS11 {
		fake := newFakePKCS11(t, key, false)
		fake.activeContexts = &activeContexts
		fake.initializedContexts = &initializedContexts
		fake.signEntered = entered
		fake.releaseSign = release
		return fake
	}
	fakes := []*fakePKCS11{
		newSharedFake(firstEnteredSign, releaseFirstSign),
		newSharedFake(nil, nil),
	}
	var nextFakeIndex atomic.Int32
	service := &cryptoservice{
		cfg: &model.Config{Pkcs11Lib: "/nonexistent/libtest.so"},
		newPKCS11: func(string) pkcs11Context {
			return fakes[nextFakeIndex.Add(1)-1]
		},
	}
	pdfData := buildTestPDFBytes()
	pngBytes, err := base64.StdEncoding.DecodeString(testPNGData)
	if err != nil {
		t.Fatalf("base64.DecodeString: %v", err)
	}
	stamp := &model.StampImage{Image: pngBytes, UpperRightX: 100, UpperRightY: 100}

	runSignPDF := func() chan error {
		done := make(chan error, 1)
		go func() {
			signedPDF, signErr := service.SignPDF(pdfData, stamp, &model.SignatureInfo{}, certificate, correctPIN)
			if signErr == nil && !bytes.HasPrefix(signedPDF, []byte("%PDF-")) {
				signErr = fmt.Errorf("unexpected signed PDF output (%d bytes)", len(signedPDF))
			}
			done <- signErr
		}()
		return done
	}

	firstDone := runSignPDF()
	select {
	case <-firstEnteredSign:
	case firstErr := <-firstDone:
		t.Fatalf("first SignPDF failed before Sign: %v", firstErr)
	}

	secondDone := runSignPDF()
	stackBuffer := make([]byte, 64<<10)
	for initializedContexts.Load() < 2 && len(secondDone) == 0 {
		stackSize := runtime.Stack(stackBuffer, true)
		stackDump := string(stackBuffer[:stackSize])
		if strings.Contains(stackDump, "[sync.Mutex.Lock]:") && strings.Count(stackDump, ".SignPDF(") >= 2 {
			break
		}
		runtime.Gosched()
	}
	close(releaseFirstSign)

	if firstErr := <-firstDone; firstErr != nil {
		t.Errorf("first SignPDF: %v", firstErr)
	}
	if secondErr := <-secondDone; secondErr != nil {
		t.Errorf("second SignPDF: %v", secondErr)
	}
	expectedCalls := slices.Concat(setupCalls, signWithoutContextCalls, teardownCalls)
	for _, fake := range fakes {
		fake.assertCalls(t, expectedCalls)
		fake.assertCleanedUp(t)
	}
}
