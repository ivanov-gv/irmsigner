package api

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

type signCustomFileTestCrypto struct {
	model.CryptoService
	certificates []*model.Certificate
}

func (c signCustomFileTestCrypto) ListHardwareCertificates() ([]*model.Certificate, error) {
	return c.certificates, nil
}

func TestSignCustomFileCertificateNotFound(t *testing.T) {
	crypto := signCustomFileTestCrypto{
		certificates: []*model.Certificate{{
			SerialNumber: "0123456789ABCDEF",
			Thumbprint:   "00112233445566778899",
			IssuedTo:     "Sanitized Signer",
			ValidTill:    time.Date(2028, time.January, 1, 0, 0, 0, 0, time.UTC),
			X509Cert:     &x509.Certificate{Subject: pkix.Name{CommonName: "Sanitized Signer"}},
			SlotId:       1,
			ObjId:        []byte{1, 2, 3},
		}},
	}
	logger := zerolog.New(io.Discard)
	app := api{crypto: crypto, log: &logger}

	err := app.SignCustomFile("unused.pdf", "not-the-listed-serial")
	if err != model.ErrNotFound {
		t.Fatalf("SignCustomFile() error = %v, want %v", err, model.ErrNotFound)
	}
}
