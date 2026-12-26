//go:build !linux

package keyring

// Supported reports whether this platform has a Secret Service keyring integration.
func Supported() bool { return false }

// HasPIN reports that saved PINs are unavailable on this platform.
func HasPIN(Token) (bool, error) {
	return false, ErrUnsupportedPlatform
}

// ReadPIN returns no saved PIN when the platform has no supported keyring integration.
func ReadPIN(Token) (string, error) {
	return "", ErrUnsupportedPlatform
}

// SavePIN reports that saved PINs are unavailable on this platform.
func SavePIN(Token, string) error {
	return ErrUnsupportedPlatform
}
