//go:build linux

package keyring

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
)

const (
	testTokenLabel      = "Test Hardware Token"
	testTokenSerial     = "TEST-SERIAL-1"
	testTokenMaker      = "Test Manufacturer"
	testTokenModel      = "Test Model"
	otherTokenMaker     = "Another Manufacturer"
	testPIN             = "Dummy-Test-PIN"
	otherTokenLabel     = testTokenLabel
	otherTokenSerial    = "TEST-SERIAL-2"
	otherPIN            = "Other-Test-PIN"
	testCollectionLabel = "IRMSigner"
	testApplication     = "irmsigner"
)

func testTokenIdentity(label, serial string) Token {
	return Token{Label: label, Serial: serial, Manufacturer: testTokenMaker, Model: testTokenModel}
}

func TestSupported(t *testing.T) {
	if !Supported() {
		t.Fatal("Supported returned false on Linux")
	}
}

func TestHasPINDoesNotPrompt(t *testing.T) {
	service := startTestSecretService(t)
	collectionPath := addTestCollection(t, service, testCollectionLabel, true)
	addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)

	hasPIN, err := HasPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
	if err != nil || !hasPIN {
		t.Fatalf("HasPIN returned (%t, %v), want (true, nil)", hasPIN, err)
	}
	for _, event := range service.events() {
		if event == "Lock" || event == "Unlock" || event == "Prompt" {
			t.Errorf("HasPIN unexpectedly prompted or changed lock state: %v", service.events())
			break
		}
	}
	if hasPIN, err := HasPIN(Token{Label: testTokenLabel + "!", Serial: testTokenSerial, Manufacturer: testTokenMaker, Model: testTokenModel}); err != nil || hasPIN {
		t.Fatalf("HasPIN matched a different token label: (%t, %v)", hasPIN, err)
	}
	if hasPIN, err := HasPIN(Token{Label: testTokenLabel, Serial: testTokenSerial + "!", Manufacturer: testTokenMaker, Model: testTokenModel}); err != nil || hasPIN {
		t.Fatalf("HasPIN matched a different token serial: (%t, %v)", hasPIN, err)
	}
	if service.countEvent("Prompt") != 0 {
		t.Fatalf("HasPIN prompted while checking exact attributes: %v", service.events())
	}
}

func TestReadPINFindsOnlyTheDedicatedCollectionItem(t *testing.T) {
	t.Run("no matching collection or item returns no entry without a prompt", func(t *testing.T) {
		service := startTestSecretService(t)
		if hasPIN, err := HasPIN(testTokenIdentity(testTokenLabel, testTokenSerial)); err != nil || hasPIN {
			t.Fatalf("HasPIN without a collection returned (%t, %v), want (false, nil)", hasPIN, err)
		}
		_, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if !errors.Is(err, ErrNoEntry) {
			t.Fatalf("ReadPIN without a collection returned %v, want ErrNoEntry", err)
		}

		loginCollectionPath := addTestCollection(t, service, "Login", false)
		addTestItem(t, service, loginCollectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		_, err = ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if !errors.Is(err, ErrNoEntry) {
			t.Fatalf("ReadPIN used a non-IRMSigner collection: %v", err)
		}
		if service.countEvent("Prompt") != 0 {
			t.Fatalf("lookup without an item prompted: %v", service.events())
		}
	})

	t.Run("duplicate IRMSigner collections are rejected", func(t *testing.T) {
		service := startTestSecretService(t)
		addTestCollection(t, service, testCollectionLabel, true)
		addTestCollection(t, service, testCollectionLabel, true)
		if _, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial)); !errors.Is(err, ErrMultipleEntries) {
			t.Fatalf("ReadPIN with duplicate collections returned %v, want ErrMultipleEntries", err)
		}
	})

	t.Run("duplicate matching items are rejected before unlocking", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, true)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), otherPIN)
		if _, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial)); !errors.Is(err, ErrMultipleEntries) {
			t.Fatalf("ReadPIN with duplicate items returned %v, want ErrMultipleEntries", err)
		}
		if service.countEvent("Lock") != 0 || service.countEvent("Prompt") != 0 {
			t.Fatalf("ReadPIN unlocked a collection with ambiguous items: %v", service.events())
		}
	})

	t.Run("same attributes outside the collection are ignored", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		otherCollectionPath := addTestCollection(t, service, "Other collection", false)
		addTestItem(t, service, otherCollectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), otherPIN)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if err != nil || pin != testPIN {
			t.Fatalf("ReadPIN returned (%q, %v), want the item in the IRMSigner collection", pin, err)
		}
	})

	t.Run("nested item paths are not collection items", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		nestedPath := dbus.ObjectPath(fmt.Sprintf("%s/nested/item", collectionPath))
		service.addItem(collectionPath, nestedPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		if _, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial)); !errors.Is(err, ErrNoEntry) {
			t.Fatalf("ReadPIN accepted an item below a nested path: %v", err)
		}
		if service.countEvent("Lock") != 0 {
			t.Fatalf("ReadPIN locked a collection without a direct item: %v", service.events())
		}
	})
}

func TestReadPINLocksAroundOneRead(t *testing.T) {
	service := startTestSecretService(t)
	collectionPath := addTestCollection(t, service, testCollectionLabel, false)
	addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)

	gotPIN, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
	if err != nil || gotPIN != testPIN {
		t.Fatalf("ReadPIN returned (%q, %v), want the saved PIN", gotPIN, err)
	}
	assertEventOrder(t, service.events(), "Lock", "Unlock", "Prompt", "GetSecret", "Lock")
	if service.collectionLocked(collectionPath) != true {
		t.Fatal("ReadPIN did not leave the collection locked")
	}
}

func TestReadPINSkipsUnrelatedPromptSignal(t *testing.T) {
	service := startTestSecretService(t)
	collectionPath := addTestCollection(t, service, testCollectionLabel, false)
	addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
	service.setUnrelatedPromptSignals(true)

	pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
	if err != nil || pin != testPIN {
		t.Fatalf("ReadPIN after unrelated prompt signals returned (%q, %v), want the saved PIN", pin, err)
	}
}

func TestReadPINLocksAfterFailure(t *testing.T) {
	t.Run("failed secret read", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		service.setGetSecretFailure(true)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if pin != "" || !errors.Is(err, ErrDBusFailure) {
			t.Fatalf("ReadPIN after a secret failure returned (%q, %v)", pin, err)
		}
		assertEventOrder(t, service.events(), "Lock", "Unlock", "Prompt", "GetSecret", "Lock")
		if !service.collectionLocked(collectionPath) {
			t.Fatal("collection remained unlocked after a failed read")
		}
	})

	t.Run("dismissed unlock prompt still locks", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		service.setDismissPrompt(true)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if pin != "" || !errors.Is(err, ErrAuthorizationDismissed) {
			t.Fatalf("ReadPIN after dismissal returned (%q, %v)", pin, err)
		}
		assertEventOrder(t, service.events(), "Lock", "Unlock", "Prompt", "Lock")
		if !service.collectionLocked(collectionPath) {
			t.Fatal("collection remained unlocked after prompt dismissal")
		}
	})

	t.Run("refused final lock never returns the PIN", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		service.setFailLockCall(2)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if pin != "" || !errors.Is(err, ErrDBusFailure) {
			t.Fatalf("ReadPIN after a refused final lock returned (%q, %v)", pin, err)
		}
		if service.countEvent("Lock") != 2 {
			t.Fatalf("ReadPIN made %d lock calls, want initial and final lock", service.countEvent("Lock"))
		}
	})
}

func TestReadPINRequiresLockAndUnlockStateTransitions(t *testing.T) {
	t.Run("successful lock reply leaves collection unlocked", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		service.setLockStaysUnlocked(true)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if pin != "" || err == nil {
			t.Fatalf("ReadPIN returned (%q, %v) after Lock left the collection unlocked", pin, err)
		}
		if service.countEvent("GetSecret") != 0 {
			t.Fatalf("ReadPIN fetched the secret without a locked collection: %v", service.events())
		}
	})

	t.Run("unlock prompt completes but collection remains locked", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
		service.setUnlockPromptStaysLocked(true)

		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if service.countEvent("GetSecret") != 0 {
			t.Error("ReadPIN called GetSecret before the collection unlocked")
		}
		if pin != "" || err == nil {
			t.Errorf("ReadPIN returned (%q, %v) after Unlock left the collection locked", pin, err)
		}
	})
}

func TestSavePINCreatesAndReplacesCollectionItem(t *testing.T) {
	service := startTestSecretService(t)
	service.setPromptOnCreateItem(true)

	if err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), testPIN); err != nil {
		t.Fatalf("SavePIN first write failed: %v", err)
	}
	collectionPaths := service.collectionPaths()
	if len(collectionPaths) != 1 {
		t.Fatalf("first SavePIN created %d collections, want one", len(collectionPaths))
	}
	collectionPath := collectionPaths[0]
	createdAlias, createItemCount, allItemsReplaced := service.saveMetadata()
	if service.collectionLabel(collectionPath) != testCollectionLabel || createdAlias != "" {
		t.Fatalf("created collection label/alias = %q/%q, want %q/empty", service.collectionLabel(collectionPath), createdAlias, testCollectionLabel)
	}
	createdAttributes, createdItemLabel := service.itemMetadata(testTokenIdentity(testTokenLabel, testTokenSerial))
	wantAttributes := map[string]string{
		"application":        testApplication,
		"token-label":        testTokenLabel,
		"token-serial":       testTokenSerial,
		"token-manufacturer": testTokenMaker,
		"token-model":        testTokenModel,
	}
	if !reflect.DeepEqual(createdAttributes, wantAttributes) || createdItemLabel != "IRMSigner - "+testTokenLabel+" - "+testTokenSerial {
		t.Fatalf("CreateItem attributes/label = (%v, %q), want (%v, %q)", createdAttributes, createdItemLabel, wantAttributes, "IRMSigner - "+testTokenLabel+" - "+testTokenSerial)
	}
	assertEventOrder(t, service.events(), "CreateCollection", "Prompt", "CreateItem", "Prompt", "Lock")
	if service.countEvent("Prompt") != 2 {
		t.Fatalf("SavePIN did not handle both prompt paths: %v", service.events())
	}
	if !service.collectionLocked(collectionPath) {
		t.Fatal("first SavePIN did not leave the collection locked")
	}

	if err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), otherPIN); err != nil {
		t.Fatalf("SavePIN replacing an item failed: %v", err)
	}
	if service.itemCount() != 1 || service.itemPIN(testTokenIdentity(testTokenLabel, testTokenSerial)) != otherPIN {
		t.Fatalf("second SavePIN did not replace the matching item: items=%d", service.itemCount())
	}
	_, createItemCount, allItemsReplaced = service.saveMetadata()
	if createItemCount != 2 || !allItemsReplaced {
		t.Fatalf("CreateItem replace flags: count=%d, all replaced=%t", createItemCount, allItemsReplaced)
	}
	if !service.collectionLocked(collectionPath) {
		t.Fatal("second SavePIN did not leave the collection locked")
	}
}

func TestSavePINKeepsTokensSeparate(t *testing.T) {
	startTestSecretService(t)
	if err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), testPIN); err != nil {
		t.Fatalf("SavePIN first token failed: %v", err)
	}
	if err := SavePIN(testTokenIdentity(otherTokenLabel, otherTokenSerial), otherPIN); err != nil {
		t.Fatalf("SavePIN second token failed: %v", err)
	}

	firstPIN, firstErr := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
	secondPIN, secondErr := ReadPIN(testTokenIdentity(otherTokenLabel, otherTokenSerial))
	if firstErr != nil || secondErr != nil || firstPIN != testPIN || secondPIN != otherPIN {
		t.Fatalf("ReadPIN mixed token values: first=(%q, %v), second=(%q, %v)", firstPIN, firstErr, secondPIN, secondErr)
	}
}

func TestSavedPINTokensWithSameLabelAndSerialButDifferentManufacturersStaySeparate(t *testing.T) {
	startTestSecretService(t)
	firstToken := testTokenIdentity(testTokenLabel, testTokenSerial)
	secondToken := firstToken
	secondToken.Manufacturer = otherTokenMaker
	firstPIN := testPIN
	secondPIN := otherPIN

	if err := SavePIN(firstToken, firstPIN); err != nil {
		t.Fatalf("SavePIN [manufacturer='%s']: %v", firstToken.Manufacturer, err)
	}
	if err := SavePIN(secondToken, secondPIN); err != nil {
		t.Fatalf("SavePIN [manufacturer='%s']: %v", secondToken.Manufacturer, err)
	}
	for _, testCase := range []struct {
		token Token
		want  string
	}{{firstToken, firstPIN}, {secondToken, secondPIN}} {
		got, err := ReadPIN(testCase.token)
		if err != nil || got != testCase.want {
			t.Errorf("ReadPIN [manufacturer='%s'] returned (%q, %v), want its own PIN", testCase.token.Manufacturer, got, err)
		}
	}
}

func TestSavePINCreateCollectionFailureLocksCollectionAndKeepsFirstError(t *testing.T) {
	service := startTestSecretService(t)
	service.setCreateCollectionFailure(true)

	err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
	if !errors.Is(err, ErrDBusFailure) || !strings.Contains(err.Error(), "org.freedesktop.Secret.Error.Failed") {
		t.Fatalf("SavePIN returned %v, want the CreateCollection error", err)
	}
	collectionPaths := service.collectionPaths()
	if len(collectionPaths) != 1 || !service.collectionLocked(collectionPaths[0]) {
		t.Fatalf("collection after failed creation was not found and locked: paths=%v events=%v", collectionPaths, service.events())
	}
	if service.countEvent("Lock") != 1 || service.countEvent("CreateItem") != 0 {
		t.Fatalf("unexpected calls after failed creation: %v", service.events())
	}
}

func TestPINValidationErrorsDoNotExposeLength(t *testing.T) {
	t.Run("save", func(t *testing.T) {
		err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), "abc")
		if !errors.Is(err, ErrNotPlausiblePIN) || strings.Contains(err.Error(), "length") || strings.Contains(err.Error(), "3") {
			t.Fatalf("SavePIN error exposed the invalid PIN length: %v", err)
		}
	})
	t.Run("read", func(t *testing.T) {
		service := startTestSecretService(t)
		collectionPath := addTestCollection(t, service, testCollectionLabel, false)
		addTestItem(t, service, collectionPath, testTokenIdentity(testTokenLabel, testTokenSerial), "abc")
		pin, err := ReadPIN(testTokenIdentity(testTokenLabel, testTokenSerial))
		if pin != "" || !errors.Is(err, ErrNotPlausiblePIN) || strings.Contains(err.Error(), "length") || strings.Contains(err.Error(), "3") {
			t.Fatalf("ReadPIN error exposed the invalid PIN length or returned a value: (%q, %v)", pin, err)
		}
	})
}

func TestSecretServiceDBusErrorIncludesNameButNotBody(t *testing.T) {
	const errorName = "org.freedesktop.Secret.Error.IsLocked"
	const errorBody = "private service response"
	err := secretServiceDBusError{cause: dbus.NewError(errorName, []any{errorBody})}
	if !strings.Contains(err.Error(), errorName) || strings.Contains(err.Error(), errorBody) {
		t.Fatalf("D-Bus error text = %q, want its name but not its body", err)
	}
}

func TestSavePINLocksAfterFailureAndDoesNotExposeInputs(t *testing.T) {
	service := startTestSecretService(t)
	collectionPath := addTestCollection(t, service, testCollectionLabel, false)
	service.setCreateItemFailure(fmt.Sprintf("%s %s %s", testTokenLabel, testTokenSerial, testPIN))

	err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), testPIN)
	if !errors.Is(err, ErrDBusFailure) {
		t.Fatalf("SavePIN failure returned %v, want ErrDBusFailure", err)
	}
	assertEventOrder(t, service.events(), "Lock", "Unlock", "Prompt", "CreateItem", "Lock")
	if !service.collectionLocked(collectionPath) {
		t.Fatal("collection remained unlocked after a failed save")
	}
	for _, input := range []string{testTokenLabel, testTokenSerial, testPIN} {
		if strings.Contains(err.Error(), input) {
			t.Errorf("SavePIN error exposed sensitive input %q: %v", input, err)
		}
	}
}

func TestSavePINRejectsPINWithoutTrimming(t *testing.T) {
	service := startTestSecretService(t)
	err := SavePIN(testTokenIdentity(testTokenLabel, testTokenSerial), testPIN+"\n")
	if !errors.Is(err, ErrNotPlausiblePIN) {
		t.Fatalf("SavePIN accepted a PIN after trimming whitespace: %v", err)
	}
	if service.countEvent("OpenSession") != 0 {
		t.Fatalf("invalid PIN opened a Secret Service session: %v", service.events())
	}
}

func TestValidPIN(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
		ok   bool
	}{
		{name: "minimum length", data: []byte("abcd"), want: "abcd", ok: true},
		{name: "maximum length", data: []byte("1234567890123456"), want: "1234567890123456", ok: true},
		{name: "one LF", data: []byte("abcd\n"), want: "abcd", ok: true},
		{name: "one CRLF", data: []byte("abcd\r\n"), want: "abcd", ok: true},
		{name: "two line breaks", data: []byte("abcd\n\n"), ok: false},
		{name: "short", data: []byte("abc"), ok: false},
		{name: "long", data: []byte("12345678901234567"), ok: false},
		{name: "space", data: []byte("abcd ef"), ok: false},
		{name: "control character", data: []byte("abcd\t"), ok: false},
		{name: "non-ASCII", data: []byte("abcé"), ok: false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, ok := validPIN(testCase.data)
			if got != testCase.want || ok != testCase.ok {
				t.Errorf("validPIN returned (%q, %t), want (%q, %t)", got, ok, testCase.want, testCase.ok)
			}
		})
	}
}

func startTestSecretService(t *testing.T) *fakeSecretService {
	t.Helper()
	daemonContext, cancelDaemon := context.WithCancel(context.Background())
	daemon := exec.CommandContext(daemonContext, "dbus-daemon", "--session", "--nofork", "--print-address=1", "--print-pid=1")
	stdout, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatalf("exec.Cmd.StdoutPipe [name='dbus-daemon']: %v", err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatalf("exec.Cmd.Start [name='dbus-daemon']: %v", err)
	}
	t.Cleanup(func() {
		cancelDaemon()
		if daemon.Process != nil {
			if err := daemon.Wait(); err != nil {
				var exitError *exec.ExitError
				if !errors.As(err, &exitError) {
					t.Errorf("exec.Cmd.Wait [name='dbus-daemon']: %v", err)
				}
			}
		}
	})

	output := bufio.NewScanner(stdout)
	if !output.Scan() {
		t.Fatalf("dbus-daemon did not print a private bus address: %v", output.Err())
	}
	busAddress := output.Text()
	if !output.Scan() {
		t.Fatalf("dbus-daemon did not print its PID: %v", output.Err())
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", busAddress)

	connection, err := dbus.Connect(busAddress)
	if err != nil {
		t.Fatalf("dbus.Connect [address='private']: %v", err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Errorf("dbus.Conn.Close [service='fake']: %v", err)
		}
	})
	if _, err := connection.RequestName(secretServiceName, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatalf("dbus.Conn.RequestName [name='Secret Service']: %v", err)
	}

	service := &fakeSecretService{
		connection:       connection,
		collections:      make(map[dbus.ObjectPath]*fakeCollection),
		items:            make(map[dbus.ObjectPath]*fakeItem),
		allItemsReplaced: true,
		promptPath:       dbus.ObjectPath("/org/freedesktop/secrets/prompt/test"),
		sessionPath:      dbus.ObjectPath("/org/freedesktop/secrets/session/test"),
	}
	for collectionNumber := range 4 {
		collectionPath := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/entry%d", collectionNumber+1))
		if err := connection.Export(fakePropertiesAPI{service: service, path: collectionPath}, collectionPath, secretPropertiesIface); err != nil {
			t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", collectionPath, secretPropertiesIface, err)
		}
		for itemNumber := range 12 {
			for _, itemPath := range []dbus.ObjectPath{
				dbus.ObjectPath(fmt.Sprintf("%s/fixture%d", collectionPath, itemNumber+1)),
				dbus.ObjectPath(fmt.Sprintf("%s/item%d", collectionPath, itemNumber+1)),
			} {
				if err := connection.Export(fakePropertiesAPI{service: service, path: itemPath}, itemPath, secretPropertiesIface); err != nil {
					t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", itemPath, secretPropertiesIface, err)
				}
				if err := connection.Export(fakeSecretItemAPI{service: service, path: itemPath}, itemPath, secretItemIface); err != nil {
					t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", itemPath, secretItemIface, err)
				}
			}
		}
		if err := connection.Export(fakeSecretCollectionAPI{service: service, collectionPath: collectionPath}, collectionPath, secretCollectionIface); err != nil {
			t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", collectionPath, secretCollectionIface, err)
		}
		nestedPath := dbus.ObjectPath(fmt.Sprintf("%s/nested/item", collectionPath))
		if err := connection.Export(fakePropertiesAPI{service: service, path: nestedPath}, nestedPath, secretPropertiesIface); err != nil {
			t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", nestedPath, secretPropertiesIface, err)
		}
		if err := connection.Export(fakeSecretItemAPI{service: service, path: nestedPath}, nestedPath, secretItemIface); err != nil {
			t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", nestedPath, secretItemIface, err)
		}
	}
	serviceObjects := []struct {
		object        any
		path          dbus.ObjectPath
		interfaceName string
	}{
		{object: fakeSecretServiceAPI{service: service}, path: secretServicePath, interfaceName: secretServiceIface},
		{object: fakePropertiesAPI{service: service, path: secretServicePath}, path: secretServicePath, interfaceName: secretPropertiesIface},
		{object: fakeSessionAPI{service: service}, path: service.sessionPath, interfaceName: "org.freedesktop.Secret.Session"},
		{object: fakePromptAPI{service: service}, path: service.promptPath, interfaceName: secretPromptIface},
	}
	for _, serviceObject := range serviceObjects {
		if err := connection.Export(serviceObject.object, serviceObject.path, serviceObject.interfaceName); err != nil {
			t.Fatalf("dbus.Conn.Export [path='%s', interface='%s']: %v", serviceObject.path, serviceObject.interfaceName, err)
		}
	}
	return service
}

type fakeSecretService struct {
	mu                      sync.Mutex
	connection              *dbus.Conn
	collections             map[dbus.ObjectPath]*fakeCollection
	items                   map[dbus.ObjectPath]*fakeItem
	eventLog                []string
	collectionCount         int
	itemCountCreated        int
	lockCalls               int
	failLockCall            int
	lockStaysUnlocked       bool
	getSecretFailure        bool
	createCollectionFails   bool
	createItemFailure       string
	createItemCount         int
	allItemsReplaced        bool
	createdAlias            string
	createdAttributes       map[string]string
	createdItemLabel        string
	promptOnCreateItem      bool
	unrelatedPromptSignals  bool
	dismissPrompt           bool
	unlockPromptStaysLocked bool
	pendingPromptAction     string
	pendingCollectionPath   dbus.ObjectPath
	pendingResultPath       dbus.ObjectPath
	promptPath              dbus.ObjectPath
	sessionPath             dbus.ObjectPath
}

type fakeCollection struct {
	label  string
	locked bool
}

type fakeItem struct {
	collectionPath dbus.ObjectPath
	attributes     map[string]string
	label          string
	pin            string
}

type fakeSecretServiceAPI struct{ service *fakeSecretService }

func (s fakeSecretServiceAPI) OpenSession(string, dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	s.service.record("OpenSession")
	return dbus.MakeVariant(""), s.service.sessionPath, nil
}

func (s fakeSecretServiceAPI) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	s.service.record("SearchItems")
	s.service.mu.Lock()
	defer s.service.mu.Unlock()
	var unlockedItems []dbus.ObjectPath
	var lockedItems []dbus.ObjectPath
	for itemPath, item := range s.service.items {
		if !matchesAttributes(item.attributes, attributes) {
			continue
		}
		collection := s.service.collections[item.collectionPath]
		if collection.locked {
			lockedItems = append(lockedItems, itemPath)
		} else {
			unlockedItems = append(unlockedItems, itemPath)
		}
	}
	return unlockedItems, lockedItems, nil
}

func (s fakeSecretServiceAPI) Lock(collectionPaths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.service.record("Lock")
	s.service.mu.Lock()
	defer s.service.mu.Unlock()
	s.service.lockCalls++
	if s.service.failLockCall == s.service.lockCalls {
		return nil, "/", dbus.NewError("org.freedesktop.Secret.Error.Failed", []any{"lock refused"})
	}
	for _, collectionPath := range collectionPaths {
		if collection := s.service.collections[collectionPath]; collection != nil && !s.service.lockStaysUnlocked {
			collection.locked = true
		}
	}
	return collectionPaths, "/", nil
}

func (s fakeSecretServiceAPI) Unlock(collectionPaths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.service.record("Unlock")
	s.service.mu.Lock()
	defer s.service.mu.Unlock()
	s.service.pendingPromptAction = "unlock"
	s.service.pendingCollectionPath = collectionPaths[0]
	s.service.pendingResultPath = collectionPaths[0]
	return nil, s.service.promptPath, nil
}

func (s fakeSecretServiceAPI) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.service.record("CreateCollection")
	labelVariant, hasLabel := properties[secretCollectionIface+".Label"]
	label, ok := labelVariant.Value().(string)
	if !hasLabel || !ok {
		return "", "/", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", []any{"collection label missing"})
	}
	collectionPath := s.service.registerCollection(label, true)
	s.service.mu.Lock()
	createFails := s.service.createCollectionFails
	s.service.createdAlias = alias
	s.service.pendingPromptAction = "createCollection"
	s.service.pendingCollectionPath = collectionPath
	s.service.pendingResultPath = collectionPath
	s.service.mu.Unlock()
	if createFails {
		s.service.mu.Lock()
		s.service.collections[collectionPath].locked = false
		s.service.mu.Unlock()
		return "", "/", dbus.NewError("org.freedesktop.Secret.Error.Failed", []any{"creation response failed"})
	}
	return "/", s.service.promptPath, nil
}

type fakeSecretCollectionAPI struct {
	service        *fakeSecretService
	collectionPath dbus.ObjectPath
}

func (c fakeSecretCollectionAPI) CreateItem(properties map[string]dbus.Variant, secret secretValue, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c.service.record("CreateItem")
	c.service.mu.Lock()
	if c.service.collections[c.collectionPath] == nil {
		c.service.mu.Unlock()
		return "", "/", dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", nil)
	}
	if c.service.createItemFailure != "" {
		failureText := c.service.createItemFailure
		c.service.mu.Unlock()
		return "", "/", dbus.NewError("org.freedesktop.Secret.Error.Failed", []any{failureText})
	}
	attributesVariant, hasAttributes := properties[secretItemIface+".Attributes"]
	attributes, attributesOK := attributesVariant.Value().(map[string]string)
	labelVariant, hasLabel := properties[secretItemIface+".Label"]
	label, labelOK := labelVariant.Value().(string)
	if !hasAttributes || !attributesOK || !hasLabel || !labelOK {
		c.service.mu.Unlock()
		return "", "/", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", []any{"item attributes or label missing"})
	}
	c.service.createItemCount++
	c.service.allItemsReplaced = c.service.allItemsReplaced && replace
	c.service.createdAttributes = cloneAttributes(attributes)
	c.service.createdItemLabel = label
	var itemPath dbus.ObjectPath
	if replace {
		for path, item := range c.service.items {
			if item.collectionPath == c.collectionPath && matchesAttributes(item.attributes, attributes) {
				itemPath = path
				item.pin = string(secret.Value)
				item.label = label
				break
			}
		}
	}
	if itemPath == "" {
		c.service.itemCountCreated++
		itemPath = dbus.ObjectPath(fmt.Sprintf("%s/item%d", c.collectionPath, c.service.itemCountCreated))
		c.service.items[itemPath] = &fakeItem{
			collectionPath: c.collectionPath,
			attributes:     cloneAttributes(attributes),
			label:          label,
			pin:            string(secret.Value),
		}
	}
	if c.service.promptOnCreateItem {
		c.service.pendingPromptAction = "createItem"
		c.service.pendingCollectionPath = c.collectionPath
		c.service.pendingResultPath = itemPath
	}
	promptPath := dbus.ObjectPath("/")
	if c.service.promptOnCreateItem {
		promptPath = c.service.promptPath
	}
	c.service.mu.Unlock()
	return itemPath, promptPath, nil
}

type fakePropertiesAPI struct {
	service *fakeSecretService
	path    dbus.ObjectPath
}

func (p fakePropertiesAPI) Get(interfaceName, propertyName string) (dbus.Variant, *dbus.Error) {
	p.service.record("Get:" + propertyName)
	p.service.mu.Lock()
	defer p.service.mu.Unlock()
	if p.path == secretServicePath && interfaceName == secretServiceIface && propertyName == "Collections" {
		collectionPaths := make([]dbus.ObjectPath, 0, len(p.service.collections))
		for collectionPath := range p.service.collections {
			collectionPaths = append(collectionPaths, collectionPath)
		}
		sort.Slice(collectionPaths, func(firstIndex, secondIndex int) bool {
			return collectionPaths[firstIndex] < collectionPaths[secondIndex]
		})
		return dbus.MakeVariant(collectionPaths), nil
	}
	if interfaceName == secretCollectionIface && propertyName == "Label" {
		if collection := p.service.collections[p.path]; collection != nil {
			return dbus.MakeVariant(collection.label), nil
		}
	}
	if interfaceName == secretCollectionIface && propertyName == "Locked" {
		if collection := p.service.collections[p.path]; collection != nil {
			return dbus.MakeVariant(collection.locked), nil
		}
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", []any{"property unavailable"})
}

type fakeSessionAPI struct{ service *fakeSecretService }

func (s fakeSessionAPI) Close() *dbus.Error {
	s.service.record("Session.Close")
	return nil
}

type fakePromptAPI struct{ service *fakeSecretService }

func (p fakePromptAPI) Prompt(string) *dbus.Error {
	p.service.record("Prompt")
	p.service.mu.Lock()
	dismissed := p.service.dismissPrompt
	unrelatedPromptSignals := p.service.unrelatedPromptSignals
	unlockPromptStaysLocked := p.service.unlockPromptStaysLocked
	action := p.service.pendingPromptAction
	collectionPath := p.service.pendingCollectionPath
	resultPath := p.service.pendingResultPath
	if !dismissed && (action == "createCollection" || (action == "unlock" && !unlockPromptStaysLocked)) {
		if collection := p.service.collections[collectionPath]; collection != nil {
			collection.locked = false
		}
	}
	p.service.pendingPromptAction = ""
	p.service.mu.Unlock()
	result := any([]dbus.ObjectPath(nil))
	if action == "createCollection" || action == "createItem" {
		result = resultPath
	}
	if unrelatedPromptSignals {
		if err := p.service.connection.Emit(p.service.promptPath, secretPromptIface+".Progress"); err != nil {
			return dbus.NewError("org.freedesktop.DBus.Error.Failed", []any{"unrelated prompt signal failed"})
		}
	}
	if err := p.service.connection.Emit(p.service.promptPath, secretPromptIface+".Completed", dismissed, dbus.MakeVariant(result)); err != nil {
		return dbus.NewError("org.freedesktop.DBus.Error.Failed", []any{"prompt signal failed"})
	}
	return nil
}

func (fakePromptAPI) Dismiss() *dbus.Error { return nil }

func (s *fakeSecretService) registerCollection(label string, locked bool) dbus.ObjectPath {
	s.mu.Lock()
	s.collectionCount++
	collectionPath := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/entry%d", s.collectionCount))
	s.collections[collectionPath] = &fakeCollection{label: label, locked: locked}
	s.mu.Unlock()
	return collectionPath
}

func (s *fakeSecretService) setGetSecretFailure(failure bool) {
	s.mu.Lock()
	s.getSecretFailure = failure
	s.mu.Unlock()
}

func (s *fakeSecretService) setCreateCollectionFailure(failure bool) {
	s.mu.Lock()
	s.createCollectionFails = failure
	s.mu.Unlock()
}

func (s *fakeSecretService) setLockStaysUnlocked(staysUnlocked bool) {
	s.mu.Lock()
	s.lockStaysUnlocked = staysUnlocked
	s.mu.Unlock()
}

func (s *fakeSecretService) setUnlockPromptStaysLocked(staysLocked bool) {
	s.mu.Lock()
	s.unlockPromptStaysLocked = staysLocked
	s.mu.Unlock()
}

func (s *fakeSecretService) setDismissPrompt(dismiss bool) {
	s.mu.Lock()
	s.dismissPrompt = dismiss
	s.mu.Unlock()
}

func (s *fakeSecretService) setFailLockCall(callNumber int) {
	s.mu.Lock()
	s.failLockCall = callNumber
	s.mu.Unlock()
}

func (s *fakeSecretService) setPromptOnCreateItem(prompt bool) {
	s.mu.Lock()
	s.promptOnCreateItem = prompt
	s.mu.Unlock()
}

func (s *fakeSecretService) setUnrelatedPromptSignals(unrelated bool) {
	s.mu.Lock()
	s.unrelatedPromptSignals = unrelated
	s.mu.Unlock()
}

func (s *fakeSecretService) setCreateItemFailure(message string) {
	s.mu.Lock()
	s.createItemFailure = message
	s.mu.Unlock()
}

type fakeSecretItemAPI struct {
	service *fakeSecretService
	path    dbus.ObjectPath
}

func (i fakeSecretItemAPI) GetSecret(sessionPath dbus.ObjectPath) (secretValue, *dbus.Error) {
	i.service.record("GetSecret")
	i.service.mu.Lock()
	defer i.service.mu.Unlock()
	if i.service.getSecretFailure {
		return secretValue{}, dbus.NewError("org.freedesktop.Secret.Error.Failed", []any{"secret read failed"})
	}
	item := i.service.items[i.path]
	if item == nil {
		return secretValue{}, dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", nil)
	}
	return secretValue{Session: sessionPath, Value: []byte(item.pin), ContentType: "text/plain"}, nil
}

func (s *fakeSecretService) addItem(collectionPath, itemPath dbus.ObjectPath, token Token, pin string) {
	attributes := map[string]string{
		"application":        testApplication,
		"token-label":        token.Label,
		"token-serial":       token.Serial,
		"token-manufacturer": token.Manufacturer,
		"token-model":        token.Model,
	}
	s.mu.Lock()
	s.items[itemPath] = &fakeItem{collectionPath: collectionPath, attributes: attributes, pin: pin}
	s.mu.Unlock()
}

func addTestCollection(t *testing.T, service *fakeSecretService, label string, locked bool) dbus.ObjectPath {
	t.Helper()
	return service.registerCollection(label, locked)
}

func addTestItem(t *testing.T, service *fakeSecretService, collectionPath dbus.ObjectPath, token Token, pin string) {
	t.Helper()
	itemPath := dbus.ObjectPath(fmt.Sprintf("%s/fixture%d", collectionPath, service.nextFixtureItem()))
	service.addItem(collectionPath, itemPath, token, pin)
}

func (s *fakeSecretService) nextFixtureItem() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.itemCountCreated++
	return s.itemCountCreated
}

func (s *fakeSecretService) record(event string) {
	s.mu.Lock()
	s.eventLog = append(s.eventLog, event)
	s.mu.Unlock()
}

func (s *fakeSecretService) events() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.eventLog...)
}

func (s *fakeSecretService) countEvent(wanted string) int {
	count := 0
	for _, event := range s.events() {
		if event == wanted {
			count++
		}
	}
	return count
}

func (s *fakeSecretService) collectionLocked(collectionPath dbus.ObjectPath) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.collections[collectionPath].locked
}

func (s *fakeSecretService) collectionLabel(collectionPath dbus.ObjectPath) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.collections[collectionPath].label
}

func (s *fakeSecretService) collectionPaths() []dbus.ObjectPath {
	s.mu.Lock()
	defer s.mu.Unlock()
	collectionPaths := make([]dbus.ObjectPath, 0, len(s.collections))
	for collectionPath := range s.collections {
		collectionPaths = append(collectionPaths, collectionPath)
	}
	sort.Slice(collectionPaths, func(firstIndex, secondIndex int) bool {
		return collectionPaths[firstIndex] < collectionPaths[secondIndex]
	})
	return collectionPaths
}

func (s *fakeSecretService) itemCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *fakeSecretService) saveMetadata() (string, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createdAlias, s.createItemCount, s.allItemsReplaced
}

func (s *fakeSecretService) itemMetadata(token Token) (map[string]string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !matchesAttributes(s.createdAttributes, map[string]string{
		"token-label":        token.Label,
		"token-serial":       token.Serial,
		"token-manufacturer": token.Manufacturer,
		"token-model":        token.Model,
	}) {
		return nil, ""
	}
	return cloneAttributes(s.createdAttributes), s.createdItemLabel
}

func (s *fakeSecretService) itemPIN(token Token) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range s.items {
		if matchesAttributes(item.attributes, map[string]string{
			"token-label":        token.Label,
			"token-serial":       token.Serial,
			"token-manufacturer": token.Manufacturer,
			"token-model":        token.Model,
		}) {
			return item.pin
		}
	}
	return ""
}

func matchesAttributes(itemAttributes, wantedAttributes map[string]string) bool {
	for name, value := range wantedAttributes {
		if itemAttributes[name] != value {
			return false
		}
	}
	return true
}

func cloneAttributes(attributes map[string]string) map[string]string {
	clonedAttributes := make(map[string]string, len(attributes))
	for name, value := range attributes {
		clonedAttributes[name] = value
	}
	return clonedAttributes
}

func assertEventOrder(t *testing.T, events []string, wantedEvents ...string) {
	t.Helper()
	wantedIndex := 0
	for _, event := range events {
		if wantedIndex < len(wantedEvents) && event == wantedEvents[wantedIndex] {
			wantedIndex++
		}
	}
	if wantedIndex != len(wantedEvents) {
		t.Errorf("event order %v did not contain %v", events, wantedEvents)
	}
}
