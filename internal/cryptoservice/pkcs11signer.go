package cryptoservice

import (
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

// DER prefixes of DigestInfo for RSASSA-PKCS1-v1_5 (RFC 8017, section 9.2)
var digestInfoPrefix = map[crypto.Hash][]byte{
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

type pkcs11Context interface {
	Initialize(opts ...pkcs11.InitializeOption) error
	Finalize() error
	Destroy()
	OpenSession(slot uint, flags uint) (pkcs11.SessionHandle, error)
	CloseSession(sh pkcs11.SessionHandle) error
	Login(sh pkcs11.SessionHandle, userType uint, pin string) error
	Logout(sh pkcs11.SessionHandle) error
	FindObjectsInit(sh pkcs11.SessionHandle, temp []*pkcs11.Attribute) error
	FindObjects(sh pkcs11.SessionHandle, max int) ([]pkcs11.ObjectHandle, bool, error)
	FindObjectsFinal(sh pkcs11.SessionHandle) error
	GetAttributeValue(sh pkcs11.SessionHandle, o pkcs11.ObjectHandle, a []*pkcs11.Attribute) ([]*pkcs11.Attribute, error)
	SignInit(sh pkcs11.SessionHandle, m []*pkcs11.Mechanism, o pkcs11.ObjectHandle) error
	Sign(sh pkcs11.SessionHandle, message []byte) ([]byte, error)
}

type pkcs11Signer struct {
	p                  pkcs11Context
	slot               uint
	session            pkcs11.SessionHandle
	key                pkcs11.ObjectHandle
	pin                string
	publicKey          *rsa.PublicKey
	alwaysAuthenticate bool
	sessionOpen        bool
	logoutOnClose      bool
	closed             bool
}

func (s *pkcs11Signer) open(keyID []byte) error {
	session, err := s.p.OpenSession(s.slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("p.OpenSession [slot='%d']: %w", s.slot, err)
	}
	s.session = session
	s.sessionOpen = true

	if err := s.p.Login(s.session, pkcs11.CKU_USER, s.pin); err != nil {
		if !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
			return fmt.Errorf("p.Login [slot='%d', userType='CKU_USER']: %w", s.slot, err)
		}
	} else {
		s.logoutOnClose = true
	}

	if err := s.p.FindObjectsInit(s.session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
	}); err != nil {
		return fmt.Errorf("p.FindObjectsInit [slot='%d']: %w", s.slot, err)
	}
	objects, _, findErr := s.p.FindObjects(s.session, 1)
	finalErr := s.p.FindObjectsFinal(s.session)
	if findErr != nil {
		return fmt.Errorf("p.FindObjects [slot='%d']: %w", s.slot, findErr)
	}
	if finalErr != nil {
		return fmt.Errorf("p.FindObjectsFinal [slot='%d']: %w", s.slot, finalErr)
	}
	if len(objects) == 0 {
		return fmt.Errorf("%w [slot='%d']", model.ErrNotFound, s.slot)
	}
	s.key = objects[0]

	attrs, err := s.p.GetAttributeValue(s.session, s.key, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_AUTHENTICATE, nil),
	})
	if err != nil {
		if !errors.Is(err, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)) {
			return fmt.Errorf("p.GetAttributeValue [slot='%d', attribute='CKA_ALWAYS_AUTHENTICATE']: %w", s.slot, err)
		}
	} else if len(attrs) > 0 && len(attrs[0].Value) > 0 {
		s.alwaysAuthenticate = attrs[0].Value[0] != 0
	}
	return nil
}

func (s *pkcs11Signer) Public() crypto.PublicKey {
	return s.publicKey
}

func (s *pkcs11Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.closed {
		return nil, ErrSignerClosed
	}
	if _, isPSS := opts.(*rsa.PSSOptions); isPSS {
		return nil, fmt.Errorf("%w [opts='%T']", ErrUnsupportedSignatureOpts, opts)
	}
	hash := crypto.Hash(0)
	if opts != nil {
		hash = opts.HashFunc()
	}
	prefix, ok := digestInfoPrefix[hash]
	if !ok {
		return nil, fmt.Errorf("%w [hash='%s']", ErrUnsupportedHash, hash)
	}
	if len(digest) != hash.Size() {
		return nil, fmt.Errorf("%w [hash='%s', length='%d']", ErrInvalidDigestLength, hash, len(digest))
	}
	message := make([]byte, 0, len(prefix)+len(digest))
	message = append(message, prefix...)
	message = append(message, digest...)

	mechanism := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}
	if err := s.p.SignInit(s.session, mechanism, s.key); err != nil {
		return nil, fmt.Errorf("p.SignInit [slot='%d', mechanism='CKM_RSA_PKCS']: %w", s.slot, err)
	}
	if s.alwaysAuthenticate {
		// shortcut: uses the token PIN; tokens with a separate signature PIN need a second prompt
		if err := s.p.Login(s.session, pkcs11.CKU_CONTEXT_SPECIFIC, s.pin); err != nil {
			loginErr := fmt.Errorf("%w: p.Login [slot='%d', userType='CKU_CONTEXT_SPECIFIC']: %w", ErrSignaturePINRefused, s.slot, err)
			return nil, errors.Join(loginErr, s.Close())
		}
	}
	signature, err := s.p.Sign(s.session, message)
	if err != nil {
		return nil, fmt.Errorf("p.Sign [slot='%d', mechanism='CKM_RSA_PKCS']: %w", s.slot, err)
	}
	return signature, nil
}

// Close logs out, closes the session, finalizes and destroys the PKCS#11 context.
func (s *pkcs11Signer) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.sessionOpen {
		if s.logoutOnClose {
			if err := s.p.Logout(s.session); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)) {
				errs = append(errs, fmt.Errorf("p.Logout [slot='%d']: %w", s.slot, err))
			}
		}
		if err := s.p.CloseSession(s.session); err != nil {
			errs = append(errs, fmt.Errorf("p.CloseSession [slot='%d']: %w", s.slot, err))
		}
		s.sessionOpen = false
	}
	if err := s.p.Finalize(); err != nil {
		errs = append(errs, fmt.Errorf("p.Finalize [slot='%d']: %w", s.slot, err))
	}
	s.p.Destroy()
	return errors.Join(errs...)
}
