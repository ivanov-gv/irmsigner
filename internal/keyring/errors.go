package keyring

import "errors"

var (
	// ErrAuthorizationDismissed marks an explicit cancellation of a Secret Service prompt.
	ErrAuthorizationDismissed = errors.New("saved PIN authorization was dismissed")
	// ErrAuthorizationFailure marks a failed Secret Service prompt or collection operation.
	ErrAuthorizationFailure = errors.New("saved PIN authorization failed")
	// ErrNoEntry marks the absence of the requested Secret Service collection or item.
	ErrNoEntry = errors.New("saved PIN entry was not found")
	// ErrMultipleEntries marks duplicate matching Secret Service collections or items.
	ErrMultipleEntries = errors.New("multiple saved PIN entries were found")
	// ErrNotPlausiblePIN marks a saved value that does not meet PIN requirements.
	ErrNotPlausiblePIN = errors.New("saved value is not a plausible PIN")
	// ErrDBusFailure marks a failed Secret Service D-Bus operation.
	ErrDBusFailure = errors.New("Secret Service D-Bus request failed")

	// ErrUnsupportedPlatform marks platforms without a saved-PIN keyring integration.
	ErrUnsupportedPlatform = errors.New("saved PIN keyring is unsupported on this platform")
)
