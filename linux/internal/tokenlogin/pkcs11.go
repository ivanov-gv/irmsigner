package tokenlogin

import (
	"fmt"

	"github.com/miekg/pkcs11"
)

type pkcs11Context interface {
	Initialize(...pkcs11.InitializeOption) error
	OpenSession(slotID uint, flags uint) (pkcs11.SessionHandle, error)
	Login(session pkcs11.SessionHandle, userType uint, pin string) error
	FindObjectsInit(session pkcs11.SessionHandle, template []*pkcs11.Attribute) error
	FindObjects(session pkcs11.SessionHandle, max int) ([]pkcs11.ObjectHandle, bool, error)
	FindObjectsFinal(session pkcs11.SessionHandle) error
	SignInit(session pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error
	Sign(session pkcs11.SessionHandle, message []byte) ([]byte, error)
	Logout(session pkcs11.SessionHandle) error
	CloseSession(session pkcs11.SessionHandle) error
	Finalize() error
	Destroy()
}

// findKey resolves the private key for an already-open token session.
func (s *tokenSigner) findKey(p pkcs11Context, session pkcs11.SessionHandle) (pkcs11.ObjectHandle, error) {
	attributes := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_ID, s.keyID)}
	if err := p.FindObjectsInit(session, attributes); err != nil {
		return 0, fmt.Errorf("pkcs11.Ctx.FindObjectsInit [session='%d']: %w", session, err)
	}
	objects, _, findErr := p.FindObjects(session, 1)
	finalErr := p.FindObjectsFinal(session)
	if findErr != nil {
		return 0, fmt.Errorf("pkcs11.Ctx.FindObjects [session='%d', max='1']: %w", session, findErr)
	}
	if finalErr != nil {
		return 0, fmt.Errorf("pkcs11.Ctx.FindObjectsFinal [session='%d']: %w", session, finalErr)
	}
	if len(objects) == 0 {
		return 0, fmt.Errorf("%w [keyID='%x']", errPrivateKeyNotFound, s.keyID)
	}
	return objects[0], nil
}
