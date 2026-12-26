package tokenlogin

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/digitorus/pdf"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/mannulus-immortalis/irmsigner/internal/sign"
	"github.com/miekg/pkcs11"
)

// CryptoService serializes access to the author's service and retries a missing-login signing error
// with a direct PKCS#11 signer. signPDF mirrors the author's SignPDF; compare it with
// internal/cryptoservice/cryptoservice.go and cmd/irmsigner/irmsigner.go after upstream updates.
type CryptoService struct {
	model.CryptoService
	pkcs11Lib  string
	newPKCS11  func(string) pkcs11Context
	pkcs11Lock sync.Mutex
}

// New wraps the author's crypto service with a second-login token signer.
func New(cryptoService model.CryptoService, pkcs11Lib string) *CryptoService {
	return &CryptoService{
		CryptoService: cryptoService,
		pkcs11Lib:     pkcs11Lib,
		newPKCS11: func(path string) pkcs11Context {
			ctx := pkcs11.New(path)
			if ctx == nil {
				return nil
			}
			return ctx
		},
	}
}

// ListHardwareCertificates serializes certificate enumeration with token signing.
func (c *CryptoService) ListHardwareCertificates() ([]*model.Certificate, error) {
	c.pkcs11Lock.Lock()
	defer c.pkcs11Lock.Unlock()

	return c.CryptoService.ListHardwareCertificates()
}

// SignPDF tries the author's signer first and uses the direct token signer only for a missing login.
func (c *CryptoService) SignPDF(data []byte, stamp *model.StampImage, signInfo *model.SignatureInfo, cert *model.Certificate, password string) ([]byte, error) {
	c.pkcs11Lock.Lock()
	defer c.pkcs11Lock.Unlock()

	signedPDF, err := c.CryptoService.SignPDF(data, stamp, signInfo, cert, password)
	if err == nil || !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN)) {
		return signedPDF, err
	}

	return c.signPDF(data, stamp, signInfo, cert, password)
}

func (c *CryptoService) signPDF(data []byte, stamp *model.StampImage, signInfo *model.SignatureInfo, cert *model.Certificate, password string) ([]byte, error) {
	signer := tokenSigner{
		pkcs11Lib:   c.pkcs11Lib,
		newPKCS11:   c.newPKCS11,
		slotID:      cert.SlotId,
		keyID:       cert.ObjId,
		certificate: cert.X509Cert,
		pin:         password,
	}
	bytesReader := bytes.NewReader(data)
	pdfReader, err := pdf.NewReader(bytesReader, int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("pdf.NewReader [size='%d']: %w", len(data), err)
	}
	var bytesWriter bytes.Buffer
	signInfo.Date = time.Now().Local()
	err = sign.Sign(bytesReader, &bytesWriter, pdfReader, int64(len(data)), sign.SignData{
		Signature: sign.SignDataSignature{
			Info:       sign.SignDataSignatureInfo(*signInfo),
			CertType:   sign.ApprovalSignature,
			DocMDPPerm: sign.AllowFillingExistingFormFieldsAndSignaturesPerms,
		},
		Appearance: sign.Appearance{
			Visible:          true,
			LowerLeftX:       stamp.LowerLeftX,
			LowerLeftY:       stamp.LowerLeftY,
			UpperRightX:      stamp.UpperRightX,
			UpperRightY:      stamp.UpperRightY,
			Image:            stamp.Image,
			ImageAsWatermark: false,
		},
		Signer:          &signer,
		DigestAlgorithm: crypto.SHA256,
		Certificate:     cert.X509Cert,
	})
	if err != nil {
		return nil, fmt.Errorf("sign.Sign [size='%d']: %w", len(data), err)
	}

	return bytesWriter.Bytes(), nil
}

type tokenSigner struct {
	pkcs11Lib   string
	newPKCS11   func(string) pkcs11Context
	slotID      uint
	keyID       []byte
	certificate *x509.Certificate
	pin         string
}

var sha256DigestInfoPrefix = []byte{
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
}

func (s *tokenSigner) Public() crypto.PublicKey {
	return s.certificate.PublicKey
}

func (s *tokenSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	hash := crypto.Hash(0)
	if opts != nil {
		hash = opts.HashFunc()
	}
	if hash != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("%w [hash='%s', digestSize='%d']", errUnsupportedHash, hash, len(digest))
	}

	p := s.newPKCS11(s.pkcs11Lib)
	if p == nil {
		return nil, errPKCS11Unavailable
	}
	defer p.Destroy()

	if err := p.Initialize(); err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.Initialize []: %w", err)
	}
	// Cleanup errors must not replace the operation error or discard a valid signature.
	defer func() { _ = p.Finalize() }()

	session, err := p.OpenSession(s.slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.OpenSession [slotID='%d']: %w", s.slotID, err)
	}
	defer func() { _ = p.CloseSession(session) }()
	if err := p.Login(session, pkcs11.CKU_USER, s.pin); err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.Login [slotID='%d', userType='%d']: %w", s.slotID, pkcs11.CKU_USER, err)
	}
	defer func() { _ = p.Logout(session) }()

	key, err := s.findKey(p, session)
	if err != nil {
		return nil, err
	}

	if err := p.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}, key); err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.SignInit [session='%d', key='%d']: %w", session, key, err)
	}
	if err := p.Login(session, pkcs11.CKU_CONTEXT_SPECIFIC, s.pin); err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.Login [slotID='%d', userType='%d']: %w", s.slotID, pkcs11.CKU_CONTEXT_SPECIFIC, err)
	}

	digestInfo := make([]byte, 0, len(sha256DigestInfoPrefix)+len(digest))
	digestInfo = append(digestInfo, sha256DigestInfoPrefix...)
	digestInfo = append(digestInfo, digest...)
	signature, err = p.Sign(session, digestInfo)
	if err != nil {
		return nil, fmt.Errorf("pkcs11.Ctx.Sign [session='%d']: %w", session, err)
	}
	return signature, nil
}
