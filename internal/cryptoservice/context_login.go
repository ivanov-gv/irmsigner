package cryptoservice

import (
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"

	"github.com/ThalesGroup/crypto11"
	"github.com/miekg/pkcs11"
	"github.com/rs/zerolog/log"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

var errUnsupportedContextLoginOptions = errors.New("unsupported context-specific signature options")

type contextLoginPKCS11 interface {
	OpenSession(slotID uint, flags uint) (pkcs11.SessionHandle, error)
	CloseSession(session pkcs11.SessionHandle) error
	FindObjectsInit(session pkcs11.SessionHandle, template []*pkcs11.Attribute) error
	FindObjects(session pkcs11.SessionHandle, max int) ([]pkcs11.ObjectHandle, bool, error)
	FindObjectsFinal(session pkcs11.SessionHandle) error
	GetAttributeValue(session pkcs11.SessionHandle, object pkcs11.ObjectHandle, template []*pkcs11.Attribute) ([]*pkcs11.Attribute, error)
	SignInit(session pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error
	Login(session pkcs11.SessionHandle, userType uint, pin string) error
	Sign(session pkcs11.SessionHandle, data []byte) ([]byte, error)
	Destroy()
}

type contextLoginSigner struct {
	crypto11.SignerDecrypter
	modulePath string
	slotID     uint
	keyID      []byte
	pin        string
	newContext func(string) contextLoginPKCS11
}

type contextLoginSession struct {
	context contextLoginPKCS11
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
}

func newContextLoginSigner(signer crypto11.SignerDecrypter, modulePath string, cert *model.Certificate, pin string) *contextLoginSigner {
	return &contextLoginSigner{
		SignerDecrypter: signer,
		modulePath:      modulePath,
		slotID:          cert.SlotId,
		keyID:           cert.ObjId,
		pin:             pin,
		newContext: func(modulePath string) contextLoginPKCS11 {
			return newContextLoginPKCS11(pkcs11.New(modulePath))
		},
	}
}

func newContextLoginPKCS11(ctx *pkcs11.Ctx) contextLoginPKCS11 {
	if ctx == nil {
		return nil
	}
	return ctx
}

// Sign performs a context-specific login when the token requires it.
func (s *contextLoginSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	loginSession := s.findContextLoginSession()
	if loginSession == nil {
		return s.SignerDecrypter.Sign(rand, digest, opts)
	}
	defer func() {
		if err := loginSession.context.CloseSession(loginSession.session); err != nil {
			log.Error().Err(fmt.Errorf("contextLoginSigner.Sign pkcs11.CloseSession [session='%d']: %w", loginSession.session, err)).Send()
		}
		loginSession.context.Destroy()
	}()

	digestInfo, err := contextLoginDigestInfo(digest, opts)
	if err != nil {
		return nil, err
	}
	err = loginSession.context.SignInit(loginSession.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}, loginSession.key)
	if err != nil {
		return nil, fmt.Errorf("pkcs11.SignInit [session='%d' keyID='%x']: %w", loginSession.session, s.keyID, err)
	}
	err = loginSession.context.Login(loginSession.session, pkcs11.CKU_CONTEXT_SPECIFIC, s.pin)
	if err != nil {
		return nil, fmt.Errorf("pkcs11.Login [session='%d' userType='%d']: %w", loginSession.session, pkcs11.CKU_CONTEXT_SPECIFIC, err)
	}
	signature, err := loginSession.context.Sign(loginSession.session, digestInfo)
	if err != nil {
		return nil, fmt.Errorf("pkcs11.Sign [session='%d']: %w", loginSession.session, err)
	}
	return signature, nil
}

func (s *contextLoginSigner) findContextLoginSession() (loginSession *contextLoginSession) {
	ctx := s.newContext(s.modulePath)
	if ctx == nil {
		return nil
	}
	defer func() {
		if loginSession == nil {
			ctx.Destroy()
		}
	}()

	session, err := ctx.OpenSession(s.slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		log.Warn().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.OpenSession [slot='%d' flags='%d']: %w", s.slotID, uint(pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION), err)).Send()
		return nil
	}
	defer func() {
		if loginSession == nil {
			if err := ctx.CloseSession(session); err != nil {
				log.Error().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.CloseSession [session='%d']: %w", session, err)).Send()
			}
		}
	}()

	err = ctx.FindObjectsInit(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, s.keyID),
	})
	if err != nil {
		log.Warn().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.FindObjectsInit [session='%d' keyID='%x']: %w", session, s.keyID, err)).Send()
		return nil
	}
	objects, _, findErr := ctx.FindObjects(session, 1)
	finalErr := ctx.FindObjectsFinal(session)
	if findErr != nil {
		log.Warn().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.FindObjects [session='%d' max='%d']: %w", session, 1, findErr)).Send()
	}
	if finalErr != nil {
		log.Warn().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.FindObjectsFinal [session='%d']: %w", session, finalErr)).Send()
	}
	if findErr != nil || finalErr != nil || len(objects) == 0 {
		return nil
	}

	attributes, err := ctx.GetAttributeValue(session, objects[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_AUTHENTICATE, nil),
	})
	if err != nil {
		if !errors.Is(err, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID)) {
			log.Warn().Err(fmt.Errorf("contextLoginSigner.findContextLoginSession pkcs11.GetAttributeValue [session='%d' object='%d' attributeType='%d']: %w", session, objects[0], pkcs11.CKA_ALWAYS_AUTHENTICATE, err)).Send()
		}
		return nil
	}
	if len(attributes) == 0 || attributes[0] == nil || len(attributes[0].Value) == 0 || attributes[0].Value[0] == 0 {
		return nil
	}
	return &contextLoginSession{context: ctx, session: session, key: objects[0]}
}

func contextLoginDigestInfo(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		return nil, fmt.Errorf("%w [hash='unknown']", errUnsupportedContextLoginOptions)
	}
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, fmt.Errorf("%w [options='PSS']", errUnsupportedContextLoginOptions)
	}

	hash := opts.HashFunc()
	var digestInfoPrefix []byte
	switch hash {
	case crypto.SHA256:
		digestInfoPrefix = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}
	case crypto.SHA384:
		digestInfoPrefix = []byte{0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30}
	case crypto.SHA512:
		digestInfoPrefix = []byte{0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40}
	default:
		return nil, fmt.Errorf("%w [hash='%s']", errUnsupportedContextLoginOptions, hash)
	}
	if len(digest) != hash.Size() {
		return nil, fmt.Errorf("%w [hash='%s' digestLength='%d']", errUnsupportedContextLoginOptions, hash, len(digest))
	}

	digestInfo := make([]byte, 0, len(digestInfoPrefix)+len(digest))
	digestInfo = append(digestInfo, digestInfoPrefix...)
	digestInfo = append(digestInfo, digest...)
	return digestInfo, nil
}
