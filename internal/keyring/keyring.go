package keyring

// Token identifies a PKCS#11 token for saved-PIN operations.
type Token struct {
	Label        string
	Serial       string
	Manufacturer string
	Model        string
}
