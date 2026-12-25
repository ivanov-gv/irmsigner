package cryptoservice

import "errors"

var (
	ErrUnsupportedHash          = errors.New("unsupported hash algorithm")
	ErrUnsupportedSignatureOpts = errors.New("unsupported signature options")
	ErrUnsupportedKeyType       = errors.New("unsupported certificate key type")
	ErrInvalidDigestLength      = errors.New("invalid digest length")
	ErrSignaturePINRefused      = errors.New("signature PIN was refused")
	ErrSignerClosed             = errors.New("signer is closed")
)
