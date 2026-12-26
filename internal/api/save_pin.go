package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/keyring"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	irmsPortalOrigin = "https://irms.tax.gov.me"
	refusedPINLimit  = 128
	logfmt           = "api.logPINError "
)

var errPINNotSigned = errors.New("document signing did not start")

type pinState struct {
	keyringMu        sync.Mutex
	stateMu          sync.Mutex
	savedPINInUse    bool
	savedPINReleased chan struct{}
	refusedPINs      map[keyring.Token]struct{}
	refusedPINAll    bool
	refusedPINDir    string
	hasPIN           func(keyring.Token) (bool, error)
	readPIN          func(keyring.Token) (string, error)
	savePIN          func(keyring.Token, string) error
}

func (a *api) requestPIN(cert *model.Certificate, allowed bool) (string, func(error)) {
	certTitle := "[" + cert.SerialNumber + "] " + cert.X509Cert.Subject.CommonName
	if !allowed || !keyring.Supported() {
		return a.requestPass(certTitle)
	}

	tokenInfo, err := a.crypto.TokenInfo(cert.SlotId)
	if err != nil {
		a.logPINError("CryptoService.TokenInfo", fmt.Sprintf("slot='%d'", cert.SlotId), err)
		return a.requestPass(certTitle)
	}
	token := keyring.Token{
		Label:        tokenInfo.Label,
		Serial:       tokenInfo.Serial,
		Manufacturer: tokenInfo.Manufacturer,
		Model:        tokenInfo.Model,
	}
	if !completeToken(token) || tokenInfo.PINAtRisk {
		return a.requestPass(certTitle)
	}

	if !a.pinState.keyringMu.TryLock() {
		return a.requestPassOrSave(certTitle, token)
	}
	if a.savedPINRefused(token) {
		a.pinState.keyringMu.Unlock()
		return a.requestPassOrSave(certTitle, token)
	}
	a.pinState.stateMu.Lock()
	if a.pinState.savedPINInUse {
		a.pinState.stateMu.Unlock()
		a.pinState.keyringMu.Unlock()
		return a.requestPassOrSave(certTitle, token)
	}
	a.pinState.stateMu.Unlock()

	hasPIN := a.pinState.hasPIN
	if hasPIN == nil {
		hasPIN = keyring.HasPIN
	}
	available, err := hasPIN(token)
	if err != nil {
		a.pinState.keyringMu.Unlock()
		a.logPINError("keyring.HasPIN", "token='redacted'", err)
		return a.requestPassOrSave(certTitle, token)
	}
	if !available {
		a.pinState.keyringMu.Unlock()
		return a.requestPassOrSave(certTitle, token)
	}

	readPIN := a.pinState.readPIN
	if readPIN == nil {
		readPIN = keyring.ReadPIN
	}
	pin, err := readPIN(token)
	if errors.Is(err, keyring.ErrAuthorizationDismissed) {
		a.pinState.keyringMu.Unlock()
		return "", func(error) {}
	}
	if err != nil {
		a.pinState.keyringMu.Unlock()
		a.logPINError("keyring.ReadPIN", "token='redacted'", err)
		return a.requestPassOrSave(certTitle, token)
	}
	if pin == "" {
		a.pinState.keyringMu.Unlock()
		return a.requestPassOrSave(certTitle, token)
	}

	a.pinState.stateMu.Lock()
	a.pinState.savedPINInUse = true
	a.pinState.savedPINReleased = make(chan struct{})
	a.pinState.stateMu.Unlock()
	a.pinState.keyringMu.Unlock()

	currentTokenInfo, err := a.crypto.TokenInfo(cert.SlotId)
	if err != nil {
		a.releaseSavedPIN()
		a.logPINError("CryptoService.TokenInfo", fmt.Sprintf("slot='%d'", cert.SlotId), err)
		return a.requestPassOrSave(certTitle, token)
	}
	if !sameToken(token, currentTokenInfo) || currentTokenInfo.PINAtRisk {
		a.releaseSavedPIN()
		return a.requestPassOrSave(certTitle, token)
	}
	return pin, a.pinCompletion(token, pin, true, false)
}

func (a *api) requestPass(certTitle string) (string, func(error)) {
	return a.gui.RequestPass(certTitle), func(error) {}
}

func (a *api) requestPassOrSave(certTitle string, token keyring.Token) (string, func(error)) {
	pin, save := a.gui.RequestPassOrSave(certTitle)
	return pin, a.pinCompletion(token, pin, false, save)
}

func (a *api) pinCompletion(token keyring.Token, pin string, usedSavedPIN, save bool) func(error) {
	var once sync.Once
	return func(err error) {
		once.Do(func() {
			if usedSavedPIN {
				a.pinState.keyringMu.Lock()
				if isRefusedPINError(err) {
					if markerErr := a.writeRefusedPINMarker(token); markerErr != nil {
						a.rememberRefusedPIN(token)
						a.logPINError("refused PIN marker", "state='persist'", markerErr)
					}
				}
				a.releaseSavedPIN()
				a.pinState.keyringMu.Unlock()
				return
			}
			if save && err == nil {
				// shortcut: the vendor may skip checking a PIN, so one refused try is possible and is remembered.
				go a.savePIN(token, pin)
			}
		})
	}
}

func (a *api) savePIN(token keyring.Token, pin string) {
	for {
		a.pinState.keyringMu.Lock()
		a.pinState.stateMu.Lock()
		if a.pinState.savedPINInUse {
			released := a.pinState.savedPINReleased
			a.pinState.stateMu.Unlock()
			a.pinState.keyringMu.Unlock()
			<-released
			continue
		}
		a.pinState.stateMu.Unlock()

		savePIN := a.pinState.savePIN
		if savePIN == nil {
			savePIN = keyring.SavePIN
		}
		if err := savePIN(token, pin); err != nil {
			a.pinState.keyringMu.Unlock()
			a.logPINError("keyring.SavePIN", "token='redacted'", err)
			if !errors.Is(err, keyring.ErrAuthorizationDismissed) {
				a.showPINNotSavedWarning()
			}
			return
		}
		if err := a.removeRefusedPINMarker(token); err != nil {
			a.logPINError("refused PIN marker", "state='remove'", err)
		} else {
			a.forgetRefusedPIN(token)
		}
		a.pinState.keyringMu.Unlock()
		return
	}
}

func (a *api) showPINNotSavedWarning() {
	if err := a.gui.ShowMessage("The PIN was not saved. The document is signed.", "Warning"); err != nil {
		a.logPINError("GUI.ShowMessage", "status='Warning'", err)
	}
}

func (a *api) releaseSavedPIN() {
	a.pinState.stateMu.Lock()
	if a.pinState.savedPINInUse {
		a.pinState.savedPINInUse = false
		close(a.pinState.savedPINReleased)
		a.pinState.savedPINReleased = nil
	}
	a.pinState.stateMu.Unlock()
}

func (a *api) savedPINRefused(token keyring.Token) bool {
	a.pinState.stateMu.Lock()
	_, refused := a.pinState.refusedPINs[token]
	refused = refused || a.pinState.refusedPINAll
	a.pinState.stateMu.Unlock()
	if refused {
		return true
	}

	markerPath, err := a.refusedPINMarkerPath(token)
	if err != nil {
		a.logPINError("refused PIN marker", "state='check'", err)
		return true
	}
	_, err = os.Lstat(markerPath)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		a.logPINError("os.Lstat", fmt.Sprintf("path='%s'", markerPath), err)
	}
	return true
}

func (a *api) rememberRefusedPIN(token keyring.Token) {
	a.pinState.stateMu.Lock()
	defer a.pinState.stateMu.Unlock()
	if a.pinState.refusedPINs == nil {
		a.pinState.refusedPINs = make(map[keyring.Token]struct{})
	}
	if len(a.pinState.refusedPINs) >= refusedPINLimit {
		a.pinState.refusedPINAll = true
		return
	}
	a.pinState.refusedPINs[token] = struct{}{}
}

func (a *api) forgetRefusedPIN(token keyring.Token) {
	a.pinState.stateMu.Lock()
	delete(a.pinState.refusedPINs, token)
	a.pinState.stateMu.Unlock()
}

func (a *api) writeRefusedPINMarker(token keyring.Token) error {
	markerPath, err := a.refusedPINMarkerPath(token)
	if err != nil {
		return fmt.Errorf("a.refusedPINMarkerPath [token='redacted']: %w", err)
	}
	directory := filepath.Dir(markerPath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("os.MkdirAll [path='%s']: %w", directory, err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("os.Chmod [path='%s']: %w", directory, err)
	}
	marker, err := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("os.OpenFile [path='%s', flags='O_CREATE|O_EXCL|O_WRONLY']: %w", markerPath, err)
	}
	chmodErr := marker.Chmod(0o600)
	closeErr := marker.Close()
	if chmodErr != nil {
		chmodErr = fmt.Errorf("os.File.Chmod [path='%s', mode='0600']: %w", markerPath, chmodErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("os.File.Close [path='%s']: %w", markerPath, closeErr)
	}
	if chmodErr != nil || closeErr != nil {
		return errors.Join(chmodErr, closeErr)
	}
	return nil
}

func (a *api) removeRefusedPINMarker(token keyring.Token) error {
	markerPath, err := a.refusedPINMarkerPath(token)
	if err != nil {
		return fmt.Errorf("a.refusedPINMarkerPath [token='redacted']: %w", err)
	}
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("os.Remove [path='%s']: %w", markerPath, err)
	}
	return nil
}

func (a *api) refusedPINMarkerPath(token keyring.Token) (string, error) {
	directory := a.pinState.refusedPINDir
	if directory == "" {
		userConfigDir, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("os.UserConfigDir []: %w", err)
		}
		directory = filepath.Join(userConfigDir, "irmsigner", "refused-pins")
	}
	identity := token.Label + "\x00" + token.Serial + "\x00" + token.Manufacturer + "\x00" + token.Model
	identityHash := sha256.Sum256([]byte(identity))
	return filepath.Join(directory, hex.EncodeToString(identityHash[:])), nil
}

func (a *api) logPINError(function, parameters string, err error) {
	if a.log != nil {
		a.log.Error().Err(fmt.Errorf(logfmt+"%s [%s]: %w", function, parameters, err)).Msg("Saved PIN operation failed")
	}
}

func completeToken(token keyring.Token) bool {
	return token.Label != "" && token.Serial != "" && token.Manufacturer != "" && token.Model != ""
}

func sameToken(token keyring.Token, tokenInfo model.TokenInfo) bool {
	return token.Label == tokenInfo.Label && token.Serial == tokenInfo.Serial &&
		token.Manufacturer == tokenInfo.Manufacturer && token.Model == tokenInfo.Model
}

func isRefusedPINError(err error) bool {
	for _, code := range []uint{
		pkcs11.CKR_PIN_INCORRECT,
		pkcs11.CKR_PIN_INVALID,
		pkcs11.CKR_PIN_LEN_RANGE,
		pkcs11.CKR_PIN_LOCKED,
	} {
		if errors.Is(err, pkcs11.Error(code)) {
			return true
		}
	}
	return false
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := remoteAddr
	if splitHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = splitHost
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func allowsSavedPIN(origin, remoteAddr string) bool {
	return origin == irmsPortalOrigin && isLoopbackRemoteAddr(remoteAddr)
}
