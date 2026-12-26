package tokenlogin

import (
	"testing"
	"time"
)

func TestCryptoServiceSerializesAuthorCalls(t *testing.T) {
	t.Run("sign blocks certificate listing", func(t *testing.T) {
		author := &testCryptoService{signStarted: make(chan struct{}, 1), signRelease: make(chan struct{}, 1), listStarted: make(chan struct{}, 1), listRelease: make(chan struct{}, 1)}
		service := New(author, "test-module")
		signDone := make(chan struct{})
		go func() { _, _ = service.SignPDF(nil, nil, nil, nil, ""); close(signDone) }()
		waitForSignal(t, author.signStarted)
		listDone := make(chan struct{})
		go func() { _, _ = service.ListHardwareCertificates(); close(listDone) }()
		assertBlocked(t, author.listStarted)
		author.signRelease <- struct{}{}
		waitForSignal(t, author.listStarted)
		author.listRelease <- struct{}{}
		waitForSignal(t, signDone)
		waitForSignal(t, listDone)
	})

	t.Run("certificate listing blocks sign", func(t *testing.T) {
		author := &testCryptoService{listStarted: make(chan struct{}, 1), listRelease: make(chan struct{}, 1), signStarted: make(chan struct{}, 1), signRelease: make(chan struct{}, 1)}
		service := New(author, "test-module")
		listDone := make(chan struct{})
		go func() { _, _ = service.ListHardwareCertificates(); close(listDone) }()
		waitForSignal(t, author.listStarted)
		signDone := make(chan struct{})
		go func() { _, _ = service.SignPDF(nil, nil, nil, nil, ""); close(signDone) }()
		assertBlocked(t, author.signStarted)
		author.listRelease <- struct{}{}
		waitForSignal(t, author.signStarted)
		author.signRelease <- struct{}{}
		waitForSignal(t, listDone)
		waitForSignal(t, signDone)
	})
}

func waitForSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(50 * time.Millisecond):
		t.Fatal("timed out waiting for operation")
	}
}

func assertBlocked(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
		t.Fatal("operation passed the serialization lock")
	case <-time.After(50 * time.Millisecond):
	}
}
