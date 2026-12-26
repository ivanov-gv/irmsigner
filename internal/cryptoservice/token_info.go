package cryptoservice

import (
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

// TokenInfo returns the token identity and whether another PIN attempt may be unsafe.
func (c *cryptoservice) TokenInfo(slot uint) (tokenInfo model.TokenInfo, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	context := pkcs11.New(c.cfg.Pkcs11Lib)
	if context == nil {
		return model.TokenInfo{}, fmt.Errorf("pkcs11.New [path='%s']: library unavailable", c.cfg.Pkcs11Lib)
	}
	if err := context.Initialize(); err != nil {
		context.Destroy()
		return model.TokenInfo{}, fmt.Errorf("pkcs11.Ctx.Initialize []: %w", err)
	}
	defer context.Destroy()
	defer func() {
		if finalizeErr := context.Finalize(); finalizeErr != nil {
			err = errors.Join(err, fmt.Errorf("pkcs11.Ctx.Finalize []: %w", finalizeErr))
		}
	}()

	info, err := context.GetTokenInfo(slot)
	if err != nil {
		return model.TokenInfo{}, fmt.Errorf("pkcs11.Ctx.GetTokenInfo [slot='%d']: %w", slot, err)
	}
	return tokenInfoFromPKCS11(info), nil
}

func tokenInfoFromPKCS11(info pkcs11.TokenInfo) model.TokenInfo {
	unsafePINFlags := uint(pkcs11.CKF_USER_PIN_COUNT_LOW | pkcs11.CKF_USER_PIN_FINAL_TRY | pkcs11.CKF_USER_PIN_LOCKED)
	return model.TokenInfo{
		Label:        strings.Trim(info.Label, " \x00"),
		Serial:       strings.Trim(info.SerialNumber, " \x00"),
		Manufacturer: strings.Trim(info.ManufacturerID, " \x00"),
		Model:        strings.Trim(info.Model, " \x00"),
		PINAtRisk:    info.Flags&unsafePINFlags != 0,
	}
}
