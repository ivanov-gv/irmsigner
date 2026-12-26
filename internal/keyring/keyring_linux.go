//go:build linux

package keyring

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	secretServiceTimeout  = 10 * time.Second
	promptTimeout         = 180 * time.Second
	secretServiceName     = "org.freedesktop.secrets"
	secretServicePath     = dbus.ObjectPath("/org/freedesktop/secrets")
	secretServiceIface    = "org.freedesktop.Secret.Service"
	secretCollectionIface = "org.freedesktop.Secret.Collection"
	secretItemIface       = "org.freedesktop.Secret.Item"
	secretPromptIface     = "org.freedesktop.Secret.Prompt"
	secretPropertiesIface = "org.freedesktop.DBus.Properties"
	secretCollectionLabel = "IRMSigner"
	secretApplication     = "irmsigner"
)

// Supported reports whether this platform has a Secret Service keyring integration.
func Supported() bool { return true }

// HasPIN reports whether the requested token has a saved PIN, without unlocking the collection.
func HasPIN(token Token) (bool, error) {
	return withSecretService(func(service *dbusSecretService) (bool, error) {
		collectionPath, err := service.findCollection()
		if errors.Is(err, ErrNoEntry) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		_, err = service.findItem(collectionPath, token)
		if errors.Is(err, ErrNoEntry) {
			return false, nil
		}
		return err == nil, err
	})
}

// ReadPIN unlocks the IRMSigner collection for one read and locks it again before returning.
func ReadPIN(token Token) (string, error) {
	return withSecretService(func(service *dbusSecretService) (string, error) {
		collectionPath, err := service.findCollection()
		if err != nil {
			return "", err
		}
		itemPath, err := service.findItem(collectionPath, token)
		if err != nil {
			return "", err
		}

		var secret []byte
		readErr := service.lockCollection(collectionPath)
		if readErr == nil {
			readErr = service.unlockCollection(collectionPath)
		}
		if readErr == nil {
			secret, readErr = service.getSecret(itemPath)
		}
		lockErr := service.lockCollection(collectionPath)
		if lockErr != nil {
			return "", errors.Join(readErr, lockErr)
		}
		if readErr != nil {
			return "", readErr
		}
		pin, valid := validPIN(secret)
		if !valid {
			return "", ErrNotPlausiblePIN
		}
		return pin, nil
	})
}

// SavePIN stores a validated PIN in the dedicated IRMSigner collection.
func SavePIN(token Token, pin string) error {
	validatedPIN, valid := validPIN([]byte(pin))
	if !valid || validatedPIN != pin {
		return ErrNotPlausiblePIN
	}

	_, err := withSecretService(func(service *dbusSecretService) (struct{}, error) {
		collectionPath, findErr := service.findCollection()
		createdCollection := false
		if errors.Is(findErr, ErrNoEntry) {
			collectionPath, findErr = service.createCollection()
			if findErr != nil {
				createErr := findErr
				collectionPath, findErr = service.findCollection()
				if findErr != nil {
					return struct{}{}, errors.Join(createErr, findErr)
				}
				return struct{}{}, errors.Join(createErr, service.lockCollection(collectionPath))
			}
			createdCollection = true
		}
		if findErr != nil {
			return struct{}{}, findErr
		}
		if collectionPath == "" {
			return struct{}{}, fmt.Errorf("%w: collection path is unavailable", ErrAuthorizationFailure)
		}

		var saveErr error
		if !createdCollection {
			saveErr = service.lockCollection(collectionPath)
			if saveErr == nil {
				saveErr = service.unlockCollection(collectionPath)
			}
		}
		if saveErr == nil {
			saveErr = service.createItem(collectionPath, token, pin)
		}
		lockErr := service.lockCollection(collectionPath)
		if lockErr != nil {
			return struct{}{}, errors.Join(saveErr, lockErr)
		}
		return struct{}{}, saveErr
	})
	return err
}

func validPIN(secret []byte) (string, bool) {
	secretText := string(secret)
	if strings.HasSuffix(secretText, "\r\n") {
		secret = secret[:len(secret)-2]
	} else if strings.HasSuffix(secretText, "\n") || strings.HasSuffix(secretText, "\r") {
		secret = secret[:len(secret)-1]
	}
	if len(secret) < 4 || len(secret) > 16 {
		return "", false
	}
	for _, character := range secret {
		if character < '!' || character > '~' {
			return "", false
		}
	}
	return string(secret), true
}

type dbusSecretService struct {
	connection  *dbus.Conn
	sessionPath dbus.ObjectPath
}

func withSecretService[T any](operation func(*dbusSecretService) (T, error)) (value T, err error) {
	service, err := openSecretService()
	if err != nil {
		return value, err
	}
	defer func() {
		if closeErr := service.close(); closeErr != nil {
			err = errors.Join(err, closeErr)
			var zero T
			value = zero
		}
	}()
	return operation(service)
}

func openSecretService() (*dbusSecretService, error) {
	connection, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("dbus.ConnectSessionBus [session='default']: %w", secretServiceDBusError{cause: err})
	}

	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var output dbus.Variant
	var sessionPath dbus.ObjectPath
	err = connection.Object(secretServiceName, secretServicePath).
		CallWithContext(ctx, secretServiceIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).
		Store(&output, &sessionPath)
	if err != nil {
		openErr := secretServiceCallError("OpenSession", err)
		if closeErr := connection.Close(); closeErr != nil {
			return nil, errors.Join(openErr, fmt.Errorf("dbus.Conn.Close [session='default']: %w", secretServiceDBusError{cause: closeErr}))
		}
		return nil, openErr
	}
	return &dbusSecretService{connection: connection, sessionPath: sessionPath}, nil
}

func (s *dbusSecretService) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	callErr := s.connection.Object(secretServiceName, s.sessionPath).
		CallWithContext(ctx, "org.freedesktop.Secret.Session.Close", 0).Err
	if callErr != nil {
		callErr = fmt.Errorf("dbus.CallWithContext [method='Session.Close']: %w", secretServiceDBusError{cause: callErr})
	}
	connectionErr := s.connection.Close()
	if connectionErr != nil {
		connectionErr = fmt.Errorf("dbus.Conn.Close [session='default']: %w", secretServiceDBusError{cause: connectionErr})
	}
	return errors.Join(callErr, connectionErr)
}

func (s *dbusSecretService) findCollection() (dbus.ObjectPath, error) {
	collectionVariant, err := s.getProperty(secretServicePath, secretServiceIface, "Collections")
	if err != nil {
		return "", err
	}
	collectionPaths, ok := collectionVariant.Value().([]dbus.ObjectPath)
	if !ok {
		return "", fmt.Errorf("%w: Secret Service Collections property is unavailable", ErrDBusFailure)
	}

	var matchingCollection dbus.ObjectPath
	matchingCollections := 0
	for _, collectionPath := range collectionPaths {
		labelVariant, err := s.getProperty(collectionPath, secretCollectionIface, "Label")
		if err != nil {
			return "", err
		}
		label, ok := labelVariant.Value().(string)
		if !ok {
			return "", fmt.Errorf("%w: Secret Collection Label property is unavailable", ErrDBusFailure)
		}
		if label == secretCollectionLabel {
			matchingCollection = collectionPath
			matchingCollections++
		}
	}
	if matchingCollections == 0 {
		return "", fmt.Errorf("%w [matchingCollections='%d']", ErrNoEntry, matchingCollections)
	}
	if matchingCollections > 1 {
		return "", fmt.Errorf("%w [matchingCollections='%d']", ErrMultipleEntries, matchingCollections)
	}
	return matchingCollection, nil
}

func (s *dbusSecretService) findItem(collectionPath dbus.ObjectPath, token Token) (dbus.ObjectPath, error) {
	attributes := map[string]string{
		"application":        secretApplication,
		"token-label":        token.Label,
		"token-serial":       token.Serial,
		"token-manufacturer": token.Manufacturer,
		"token-model":        token.Model,
	}
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var unlockedItems []dbus.ObjectPath
	var lockedItems []dbus.ObjectPath
	err := s.connection.Object(secretServiceName, secretServicePath).
		CallWithContext(ctx, secretServiceIface+".SearchItems", 0, attributes).
		Store(&unlockedItems, &lockedItems)
	if err != nil {
		return "", secretServiceCallError("SearchItems", err)
	}

	collectionPrefix := string(collectionPath) + "/"
	matchingItem := dbus.ObjectPath("")
	matchingItems := 0
	for _, itemPath := range append(unlockedItems, lockedItems...) {
		itemSuffix := strings.TrimPrefix(string(itemPath), collectionPrefix)
		if itemSuffix == string(itemPath) || itemSuffix == "" || strings.Contains(itemSuffix, "/") {
			continue
		}
		matchingItem = itemPath
		matchingItems++
	}
	if matchingItems == 0 {
		return "", fmt.Errorf("%w [matchingItems='%d']", ErrNoEntry, matchingItems)
	}
	if matchingItems > 1 {
		return "", fmt.Errorf("%w [matchingItems='%d']", ErrMultipleEntries, matchingItems)
	}
	return matchingItem, nil
}

func (s *dbusSecretService) lockCollection(collectionPath dbus.ObjectPath) error {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var lockedPaths []dbus.ObjectPath
	var promptPath dbus.ObjectPath
	err := s.connection.Object(secretServiceName, secretServicePath).
		CallWithContext(ctx, secretServiceIface+".Lock", 0, []dbus.ObjectPath{collectionPath}).
		Store(&lockedPaths, &promptPath)
	if err != nil {
		return secretServiceCallError("Lock", err)
	}
	if promptPath != "/" {
		if _, err := s.completePrompt(promptPath); err != nil {
			return err
		}
	}
	locked, err := s.collectionLocked(collectionPath)
	if err != nil {
		return err
	}
	if !locked {
		return fmt.Errorf("%w [collectionLocked='%t']", ErrAuthorizationFailure, locked)
	}
	return nil
}

func (s *dbusSecretService) unlockCollection(collectionPath dbus.ObjectPath) error {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var unlockedPaths []dbus.ObjectPath
	var promptPath dbus.ObjectPath
	err := s.connection.Object(secretServiceName, secretServicePath).
		CallWithContext(ctx, secretServiceIface+".Unlock", 0, []dbus.ObjectPath{collectionPath}).
		Store(&unlockedPaths, &promptPath)
	if err != nil {
		return secretServiceCallError("Unlock", err)
	}
	if promptPath != "/" {
		if _, err := s.completePrompt(promptPath); err != nil {
			return err
		}
	}
	locked, err := s.collectionLocked(collectionPath)
	if err != nil {
		return err
	}
	if locked {
		return fmt.Errorf("%w [collectionLocked='%t']", ErrAuthorizationFailure, locked)
	}
	return nil
}

func (s *dbusSecretService) collectionLocked(collectionPath dbus.ObjectPath) (bool, error) {
	lockedVariant, err := s.getProperty(collectionPath, secretCollectionIface, "Locked")
	if err != nil {
		return false, err
	}
	locked, ok := lockedVariant.Value().(bool)
	if !ok {
		return false, fmt.Errorf("%w: Secret Collection Locked property is unavailable", ErrDBusFailure)
	}
	return locked, nil
}

func (s *dbusSecretService) getSecret(itemPath dbus.ObjectPath) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var secret secretValue
	err := s.connection.Object(secretServiceName, itemPath).
		CallWithContext(ctx, secretItemIface+".GetSecret", 0, s.sessionPath).
		Store(&secret)
	if err != nil {
		return nil, secretServiceCallError("GetSecret", err)
	}
	return secret.Value, nil
}

func (s *dbusSecretService) createCollection() (dbus.ObjectPath, error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	properties := map[string]dbus.Variant{
		secretCollectionIface + ".Label": dbus.MakeVariant(secretCollectionLabel),
	}
	var collectionPath dbus.ObjectPath
	var promptPath dbus.ObjectPath
	err := s.connection.Object(secretServiceName, secretServicePath).
		CallWithContext(ctx, secretServiceIface+".CreateCollection", 0, properties, "").
		Store(&collectionPath, &promptPath)
	if err != nil {
		return "", secretServiceCallError("CreateCollection", err)
	}
	if promptPath != "/" {
		result, err := s.completePrompt(promptPath)
		if err != nil {
			return "", err
		}
		if collectionPath == "/" {
			createdPath, ok := result.Value().(dbus.ObjectPath)
			if !ok {
				return "", fmt.Errorf("%w: CreateCollection prompt result is unavailable", ErrAuthorizationFailure)
			}
			collectionPath = createdPath
		}
	}
	if collectionPath == "" || collectionPath == "/" {
		return "", fmt.Errorf("%w: CreateCollection returned no collection", ErrAuthorizationFailure)
	}
	return collectionPath, nil
}

func (s *dbusSecretService) createItem(collectionPath dbus.ObjectPath, token Token, pin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	attributes := map[string]string{
		"application":        secretApplication,
		"token-label":        token.Label,
		"token-serial":       token.Serial,
		"token-manufacturer": token.Manufacturer,
		"token-model":        token.Model,
	}
	secret := secretValue{Session: s.sessionPath, Value: []byte(pin), ContentType: "text/plain"}
	properties := map[string]dbus.Variant{
		secretItemIface + ".Label":      dbus.MakeVariant("IRMSigner - " + token.Label + " - " + token.Serial),
		secretItemIface + ".Attributes": dbus.MakeVariant(attributes),
	}
	var itemPath dbus.ObjectPath
	var promptPath dbus.ObjectPath
	err := s.connection.Object(secretServiceName, collectionPath).
		CallWithContext(ctx, secretCollectionIface+".CreateItem", 0, properties, secret, true).
		Store(&itemPath, &promptPath)
	if err != nil {
		return secretServiceCallError("CreateItem", err)
	}
	if promptPath != "/" {
		if _, err := s.completePrompt(promptPath); err != nil {
			return err
		}
	}
	return nil
}

func (s *dbusSecretService) getProperty(path dbus.ObjectPath, interfaceName, propertyName string) (dbus.Variant, error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	var property dbus.Variant
	err := s.connection.Object(secretServiceName, path).
		CallWithContext(ctx, secretPropertiesIface+".Get", 0, interfaceName, propertyName).
		Store(&property)
	if err != nil {
		propertyCallError := fmt.Errorf(
			"dbus.CallWithContext [path='%s', interface='%s', property='%s']: %w",
			path,
			interfaceName,
			propertyName,
			secretServiceDBusError{cause: err},
		)
		return dbus.Variant{}, propertyCallError
	}
	return property, nil
}

func (s *dbusSecretService) completePrompt(promptPath dbus.ObjectPath) (result dbus.Variant, err error) {
	matchOptions := []dbus.MatchOption{
		dbus.WithMatchSender(secretServiceName),
		dbus.WithMatchObjectPath(promptPath),
		dbus.WithMatchInterface(secretPromptIface),
	}
	if err := s.connection.AddMatchSignal(matchOptions...); err != nil {
		return dbus.Variant{}, fmt.Errorf("dbus.Conn.AddMatchSignal [prompt='secret']: %w", secretServiceDBusError{cause: err})
	}
	signals := make(chan *dbus.Signal, 1)
	s.connection.Signal(signals)
	defer func() {
		s.connection.RemoveSignal(signals)
		if removeErr := s.connection.RemoveMatchSignal(matchOptions...); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("dbus.Conn.RemoveMatchSignal [prompt='secret']: %w", secretServiceDBusError{cause: removeErr}))
			result = dbus.Variant{}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	promptErr := s.connection.Object(secretServiceName, promptPath).
		CallWithContext(ctx, secretPromptIface+".Prompt", 0, "").Err
	cancel()
	if promptErr != nil {
		return dbus.Variant{}, fmt.Errorf("%w: %w", ErrAuthorizationFailure, secretServiceCallError("Prompt", promptErr))
	}

	timer := time.NewTimer(promptTimeout)
	defer timer.Stop()
	for {
		select {
		case signal, open := <-signals:
			if !open {
				return dbus.Variant{}, fmt.Errorf("%w: Prompt.Completed signal is unavailable", ErrAuthorizationFailure)
			}
			if signal == nil || signal.Path != promptPath || signal.Name != secretPromptIface+".Completed" {
				continue
			}
			if len(signal.Body) != 2 {
				return dbus.Variant{}, fmt.Errorf("%w: Prompt.Completed signal is unavailable", ErrAuthorizationFailure)
			}
			dismissed, ok := signal.Body[0].(bool)
			if !ok {
				return dbus.Variant{}, fmt.Errorf("%w: Prompt.Completed dismissal result is unavailable", ErrAuthorizationFailure)
			}
			if dismissed {
				return dbus.Variant{}, ErrAuthorizationDismissed
			}
			result, ok = signal.Body[1].(dbus.Variant)
			if !ok {
				return dbus.Variant{}, fmt.Errorf("%w: Prompt.Completed result is unavailable", ErrAuthorizationFailure)
			}
			return result, nil
		case <-timer.C:
			timeoutErr := fmt.Errorf("%w [timeout='%s']", ErrAuthorizationFailure, promptTimeout)
			return dbus.Variant{}, errors.Join(timeoutErr, s.dismissPrompt(promptPath))
		}
	}
}

func (s *dbusSecretService) dismissPrompt(promptPath dbus.ObjectPath) error {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
	defer cancel()
	err := s.connection.Object(secretServiceName, promptPath).
		CallWithContext(ctx, secretPromptIface+".Dismiss", 0).Err
	if err != nil {
		return fmt.Errorf("dbus.CallWithContext [method='Prompt.Dismiss']: %w", secretServiceDBusError{cause: err})
	}
	return nil
}

type secretValue struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type secretServiceDBusError struct{ cause error }

func (e secretServiceDBusError) Error() string {
	var dbusError dbus.Error
	if errors.As(e.cause, &dbusError) && dbusError.Name != "" {
		return fmt.Sprintf("%s [name='%s']", ErrDBusFailure, dbusError.Name)
	}
	var dbusErrorPointer *dbus.Error
	if errors.As(e.cause, &dbusErrorPointer) && dbusErrorPointer.Name != "" {
		return fmt.Sprintf("%s [name='%s']", ErrDBusFailure, dbusErrorPointer.Name)
	}
	return ErrDBusFailure.Error()
}

func (e secretServiceDBusError) Unwrap() []error { return []error{ErrDBusFailure, e.cause} }

func secretServiceCallError(method string, cause error) error {
	return fmt.Errorf("dbus.CallWithContext [method='%s']: %w", method, secretServiceDBusError{cause: cause})
}
