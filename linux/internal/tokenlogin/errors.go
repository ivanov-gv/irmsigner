package tokenlogin

import "errors"

var (
	errPKCS11Unavailable  = errors.New("PKCS#11 library could not be loaded")
	errPrivateKeyNotFound = errors.New("PKCS#11 private key not found")
	errUnsupportedHash    = errors.New("unsupported signing hash")
)
