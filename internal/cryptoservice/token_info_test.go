package cryptoservice

import (
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func TestTokenInfoFromPKCS11(t *testing.T) {
	unsafeFlags := []struct {
		name  string
		flags uint
	}{
		{name: "count low", flags: pkcs11.CKF_USER_PIN_COUNT_LOW},
		{name: "final try", flags: pkcs11.CKF_USER_PIN_FINAL_TRY},
		{name: "locked", flags: pkcs11.CKF_USER_PIN_LOCKED},
	}
	for _, unsafeFlag := range unsafeFlags {
		t.Run(unsafeFlag.name, func(t *testing.T) {
			got := tokenInfoFromPKCS11(pkcs11.TokenInfo{
				Label: " \x00 Safe Token \x00 ", SerialNumber: " \x00SAFE-SERIAL\x00 ",
				ManufacturerID: " Maker ", Model: " Model ", Flags: unsafeFlag.flags,
			})
			want := model.TokenInfo{Label: "Safe Token", Serial: "SAFE-SERIAL", Manufacturer: "Maker", Model: "Model", PINAtRisk: true}
			if got != want {
				t.Fatalf("tokenInfoFromPKCS11() = %+v, want %+v", got, want)
			}
		})
	}
	t.Run("safe PIN state", func(t *testing.T) {
		got := tokenInfoFromPKCS11(pkcs11.TokenInfo{Flags: pkcs11.CKF_TOKEN_INITIALIZED})
		if got.PINAtRisk {
			t.Fatal("tokenInfoFromPKCS11() marked a safe PIN as at risk")
		}
	})
}
