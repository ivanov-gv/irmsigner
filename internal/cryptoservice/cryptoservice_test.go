package cryptoservice

import (
	"errors"
	"testing"
	"time"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func TestListHardwareCertificatesWaitsForMutex(t *testing.T) {
	service := &cryptoservice{cfg: &model.Config{Pkcs11Lib: "/nonexistent"}}
	service.mu.Lock()
	result := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		_, err := service.ListHardwareCertificates()
		result <- err
	}()
	<-started

	select {
	case err := <-result:
		service.mu.Unlock()
		t.Fatalf("ListHardwareCertificates returned while its mutex was locked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	service.mu.Unlock()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("ListHardwareCertificates() error = nil, want load error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListHardwareCertificates did not return after unlocking")
	}
}

func TestSignPDFWaitsForMutex(t *testing.T) {
	service := &cryptoservice{cfg: &model.Config{Pkcs11Lib: "/nonexistent"}}
	service.mu.Lock()
	result := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		_, err := service.SignPDF(nil, nil, nil, nil, "")
		result <- err
	}()
	<-started

	select {
	case err := <-result:
		service.mu.Unlock()
		t.Fatalf("SignPDF returned while its mutex was locked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	service.mu.Unlock()

	select {
	case err := <-result:
		if !errors.Is(err, model.ErrPasswordRequired) {
			t.Fatalf("SignPDF() error = %v, want %v", err, model.ErrPasswordRequired)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SignPDF did not return after unlocking")
	}
}
