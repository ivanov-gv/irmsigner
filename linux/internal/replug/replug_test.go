//go:build linux

package replug

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/rs/zerolog"
	"github.com/rubiojr/go-usbmon"
	"github.com/stretchr/testify/assert"
)

const (
	testSerialNumber = "sanitized-serial"
	testThumbprint   = "sanitized-thumbprint"
	testSlotID       = uint(19)
)

func TestGUIUpdateListDeduplicatesCertificateIdentities(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		change func(*model.Certificate)
		want   int
	}{
		{"first empty update is passed once", nil, 1},
		{"display-only fields are ignored", func(c *model.Certificate) {
			c.IssuedTo = "Different sanitized subject"
			c.ValidTill = c.ValidTill.Add(time.Hour)
		}, 1},
		{"thumbprint changes", func(c *model.Certificate) { c.Thumbprint = "another-sanitized-thumbprint" }, 2},
		{"serial number changes", func(c *model.Certificate) { c.SerialNumber = "another-sanitized-serial" }, 2},
		{"slot changes", func(c *model.Certificate) { c.SlotId++ }, 2},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			underlyingGUI, gui := newTestGUI(io.Discard)
			var certificates []*model.Certificate
			if testCase.change != nil {
				certificates = []*model.Certificate{testCertificate(testThumbprint, testSerialNumber, testSlotID)}
			}
			gui.UpdateList(certificates)
			if testCase.change != nil {
				testCase.change(certificates[0])
			}
			gui.UpdateList(certificates)
			assert.Equal(t, testCase.want, underlyingGUI.updateCount())
		})
	}

	t.Run("ordered identities detect a reorder", func(t *testing.T) {
		underlyingGUI, gui := newTestGUI(io.Discard)
		certificates := []*model.Certificate{testCertificate("first", "first", testSlotID), testCertificate("second", "second", testSlotID+1)}
		gui.UpdateList(certificates)
		certificates[0], certificates[1] = certificates[1], certificates[0]
		gui.UpdateList(certificates)
		assert.Equal(t, 2, underlyingGUI.updateCount())
	})
}

func TestGUIUpdateListIsSafeForConcurrentCalls(t *testing.T) {
	underlyingGUI, gui := newTestGUI(io.Discard)
	certificates := []*model.Certificate{testCertificate(testThumbprint, testSerialNumber, testSlotID)}
	gui.UpdateList(certificates)

	var waitGroup sync.WaitGroup
	for range 20 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			gui.UpdateList(certificates)
		}()
	}
	waitGroup.Wait()

	assert.Equal(t, 1, underlyingGUI.updateCount())
}

func TestGUIUpdateListDoesNotLogCertificateIdentifiers(t *testing.T) {
	var logOutput bytes.Buffer
	_, gui := newTestGUI(&logOutput)
	certificate := testCertificate(testThumbprint, testSerialNumber, testSlotID)
	gui.UpdateList([]*model.Certificate{certificate})
	assert.NotContains(t, logOutput.String(), certificate.Thumbprint)
	assert.NotContains(t, logOutput.String(), certificate.SerialNumber)
}

func TestWatcherReconcilesCertificatesAndListingErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		actualCertificate := testCertificate(testThumbprint, testSerialNumber, testSlotID)
		usbEvents := make(chan *usbmon.Device, 1)
		lister, underlyingGUI, gui, cancel, done := startTestWatcher(t, usbEvents,
			listResult{certificates: []*model.Certificate{actualCertificate}},
			listResult{certificates: []*model.Certificate{actualCertificate}},
			listResult{err: errors.New("sanitized listing failure")},
		)
		defer stopTestWatcher(cancel, done)
		synctest.Wait()

		wrongCertificate := testCertificate("wrong-thumbprint", "wrong-serial", testSlotID+1)
		gui.UpdateList([]*model.Certificate{wrongCertificate})
		time.Sleep(pollingInterval)
		synctest.Wait()
		assert.Equal(t, []certificateIdentity{snapshotCertificate(actualCertificate)}, underlyingGUI.lastUpdate())

		usbEvents <- &usbmon.Device{}
		synctest.Wait()
		waitTestPolls(1)
		assert.Equal(t, 3, lister.callCount())
		assert.Empty(t, underlyingGUI.lastUpdate())
	})
}

func TestWatcherLogsChangedListingErrors(t *testing.T) {
	for _, testCase := range []struct {
		name              string
		results           []listResult
		wantWarningCount  int
		wantErrorMessages []string
	}{
		{
			name: "repeated identical errors are logged once",
			results: []listResult{
				{err: errors.New("sanitized listing failure")},
				{err: errors.New("sanitized listing failure")},
			},
			wantWarningCount:  1,
			wantErrorMessages: []string{"sanitized listing failure"},
		},
		{
			name: "different errors are logged separately",
			results: []listResult{
				{err: errors.New("sanitized listing failure")},
				{err: errors.New("another sanitized listing failure")},
			},
			wantWarningCount:  2,
			wantErrorMessages: []string{"sanitized listing failure", "another sanitized listing failure"},
		},
		{
			name: "recovery resets the last error",
			results: []listResult{
				{err: errors.New("sanitized listing failure")},
				{},
				{err: errors.New("sanitized listing failure")},
			},
			wantWarningCount:  2,
			wantErrorMessages: []string{"sanitized listing failure"},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logOutput bytes.Buffer
				usbEvents := make(chan *usbmon.Device)
				_, _, _, cancel, done := startTestWatcherWithOutput(t, &logOutput, usbEvents, testCase.results...)
				defer stopTestWatcher(cancel, done)
				synctest.Wait()
				waitTestPolls(len(testCase.results) - 1)

				assert.Equal(t, testCase.wantWarningCount, strings.Count(logOutput.String(), "Certificate listing failed"))
				for _, errorMessage := range testCase.wantErrorMessages {
					assert.Contains(t, logOutput.String(), errorMessage)
				}
			})
		})
	}
}

func TestWatcherFindsDelayedCertificateDuringFrequentUSBEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		results := make([]listResult, 34)
		pluggedCertificate := testCertificate(testThumbprint, testSerialNumber, testSlotID)
		results[len(results)-1] = listResult{certificates: []*model.Certificate{pluggedCertificate}}
		usbEvents := make(chan *usbmon.Device, 1)
		lister, underlyingGUI, _, cancel, done := startTestWatcher(t, usbEvents, results...)
		defer stopTestWatcher(cancel, done)
		synctest.Wait()
		for range 20 {
			time.Sleep(time.Second)
			usbEvents <- &usbmon.Device{}
			synctest.Wait()
		}
		assert.Equal(t, 11, lister.callCount(), "startup plus ten two-second polls")
		waitTestPolls(23)
		assert.Equal(t, 34, lister.callCount(), "delayed certificate is discovered after 66 seconds")
		assert.Equal(t, []certificateIdentity{snapshotCertificate(pluggedCertificate)}, underlyingGUI.lastUpdate())
	})
}

func TestWatcherStopsAndRestartsPollingAtTheWindowDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		usbEvents := make(chan *usbmon.Device, 1)
		lister, _, _, cancel, done := startTestWatcher(t, usbEvents)
		defer stopTestWatcher(cancel, done)
		synctest.Wait()
		waitTestPolls(61)
		assert.Equal(t, 60, lister.callCount(), "initial window expires without USB events")
		usbEvents <- &usbmon.Device{}
		synctest.Wait()
		waitTestPolls(59)
		assert.Equal(t, 119, lister.callCount(), "USB event extends the expired window")
		waitTestPolls(2)
		assert.Equal(t, 119, lister.callCount(), "polling stops at the extended deadline")
	})
}

func TestWatcherHandlesClosedEventChannelAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		usbEvents := make(chan *usbmon.Device)
		close(usbEvents)
		lister, _, _, cancel, done := startTestWatcher(t, usbEvents)
		defer stopTestWatcher(cancel, done)
		synctest.Wait()
		assert.Equal(t, 1, lister.callCount(), "closed event channel must not busy loop")
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			assert.Fail(t, "watcher did not stop after context cancellation")
		}
	})
}

func waitTestPolls(count int) {
	for range count {
		time.Sleep(pollingInterval)
		synctest.Wait()
	}
}

func startTestWatcher(t *testing.T, usbEvents <-chan *usbmon.Device, results ...listResult) (*testCertificateLister, *recordingGUI, model.GUI, context.CancelFunc, <-chan struct{}) {
	return startTestWatcherWithOutput(t, io.Discard, usbEvents, results...)
}

func startTestWatcherWithOutput(t *testing.T, output io.Writer, usbEvents <-chan *usbmon.Device, results ...listResult) (*testCertificateLister, *recordingGUI, model.GUI, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	lister := &testCertificateLister{results: results}
	underlyingGUI := &recordingGUI{}
	logger := zerolog.New(output)
	gui := NewGUI(underlyingGUI, logger)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watch(ctx, &logger, lister, gui, usbEvents)
		close(done)
	}()
	return lister, underlyingGUI, gui, cancel, done
}

func newTestGUI(output io.Writer) (*recordingGUI, model.GUI) {
	underlyingGUI := &recordingGUI{}
	return underlyingGUI, NewGUI(underlyingGUI, zerolog.New(output))
}

func stopTestWatcher(cancel context.CancelFunc, done <-chan struct{}) {
	cancel()
	<-done
}

func testCertificate(thumbprint, serialNumber string, slotID uint) *model.Certificate {
	validTill := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	return &model.Certificate{
		SerialNumber: serialNumber,
		Thumbprint:   thumbprint,
		IssuedTo:     "Sanitized certificate subject",
		ValidTill:    validTill,
		X509Cert: &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: "Sanitized certificate subject"},
			NotAfter:     validTill,
		},
		SlotId: slotID,
		ObjId:  []byte("sanitized-key-id"),
	}
}

type listResult struct {
	certificates []*model.Certificate
	err          error
}

type testCertificateLister struct {
	results []listResult
	calls   atomic.Int32
}

func (lister *testCertificateLister) ListHardwareCertificates() ([]*model.Certificate, error) {
	resultIndex := int(lister.calls.Add(1)) - 1
	if resultIndex >= len(lister.results) {
		return nil, nil
	}
	result := lister.results[resultIndex]
	return result.certificates, result.err
}

func (lister *testCertificateLister) callCount() int {
	return int(lister.calls.Load())
}

type recordingGUI struct {
	model.GUI
	mu      sync.Mutex
	updates [][]certificateIdentity
}

func (gui *recordingGUI) UpdateList(certificates []*model.Certificate) {
	update := make([]certificateIdentity, len(certificates))
	for index, certificate := range certificates {
		update[index] = snapshotCertificate(certificate)
	}
	gui.mu.Lock()
	defer gui.mu.Unlock()
	gui.updates = append(gui.updates, update)
}

func (gui *recordingGUI) updateCount() int {
	gui.mu.Lock()
	defer gui.mu.Unlock()
	return len(gui.updates)
}

func (gui *recordingGUI) lastUpdate() []certificateIdentity {
	gui.mu.Lock()
	defer gui.mu.Unlock()
	if len(gui.updates) == 0 {
		return nil
	}
	return gui.updates[len(gui.updates)-1]
}

func snapshotCertificate(certificate *model.Certificate) certificateIdentity {
	return certificateIdentity{
		thumbprint:   certificate.Thumbprint,
		serialNumber: certificate.SerialNumber,
		slotID:       certificate.SlotId,
	}
}
