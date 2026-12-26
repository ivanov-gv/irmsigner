package model

// TokenInfo contains the identity and PIN safety state of a PKCS#11 token.
type TokenInfo struct {
	Label        string
	Serial       string
	Manufacturer string
	Model        string
	PINAtRisk    bool
}
