//go:build linux

package replug

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/rs/zerolog"
	"github.com/rubiojr/go-usbmon"
)

const (
	pollingInterval = 2 * time.Second
	pollingWindow   = 2 * time.Minute
)

type certificateLister interface {
	ListHardwareCertificates() ([]*model.Certificate, error)
}

type certificateIdentity struct {
	thumbprint   string
	serialNumber string
	slotID       uint
}

type certificateListGUI struct {
	model.GUI
	logger   zerolog.Logger
	mu       sync.Mutex
	lastList []certificateIdentity
	hasList  bool
}

// NewGUI wraps the author's GUI so identical certificate lists do not reset selection.
func NewGUI(gui model.GUI, logger zerolog.Logger) model.GUI {
	return &certificateListGUI{GUI: gui, logger: logger}
}

func (wrappedGUI *certificateListGUI) UpdateList(certificates []*model.Certificate) {
	certificateList := make([]certificateIdentity, len(certificates))
	for index, certificate := range certificates {
		certificateList[index] = certificateIdentity{
			thumbprint:   certificate.Thumbprint,
			serialNumber: certificate.SerialNumber,
			slotID:       certificate.SlotId,
		}
	}

	wrappedGUI.mu.Lock()
	defer wrappedGUI.mu.Unlock()
	if wrappedGUI.hasList && slices.Equal(wrappedGUI.lastList, certificateList) {
		return
	}
	wrappedGUI.lastList = certificateList
	wrappedGUI.hasList = true
	wrappedGUI.GUI.UpdateList(certificates)
	wrappedGUI.logger.Info().Int("certificateCount", len(certificates)).Msg("Certificate list changed")
}

// Start monitors USB events and polls the token list for the bounded availability window.
func Start(ctx context.Context, logger *zerolog.Logger, crypto certificateLister, gui model.GUI) {
	usbEvents, err := usbmon.Listen(ctx)
	if err != nil {
		logger.Error().Err(fmt.Errorf("usbmon.Listen: %w", err)).Msg("USB events listen failed; the certificate list will not follow the token")
	}
	go watch(ctx, logger, crypto, gui, usbEvents)
}

func watch(ctx context.Context, logger *zerolog.Logger, crypto certificateLister, gui model.GUI, usbEvents <-chan *usbmon.Device) {
	pollTicker := time.NewTicker(pollingInterval)
	defer pollTicker.Stop()
	pollUntil := time.Now().Add(pollingWindow)
	lastListingError := ""
	hasListingError := false
	updateList := func() {
		certificates, err := crypto.ListHardwareCertificates()
		if err != nil {
			listingError := err.Error()
			if !hasListingError || listingError != lastListingError {
				logger.Warn().Err(fmt.Errorf("crypto.ListHardwareCertificates: %w", err)).Msg("Certificate listing failed")
				lastListingError = listingError
				hasListingError = true
			}
			certificates = nil
		} else {
			hasListingError = false
		}
		gui.UpdateList(certificates)
	}
	updateList()

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-usbEvents:
			if !ok {
				usbEvents = nil
				continue
			}
			pollUntil = time.Now().Add(pollingWindow)
		case now := <-pollTicker.C:
			if now.Before(pollUntil) {
				updateList()
			}
		}
	}
}
