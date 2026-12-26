package gui

import (
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/gotk3/gotk3/gtk"
	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func TestDoubleClickStartsOneSigning(t *testing.T) {
	runtime.LockOSThread() // the test takes the place of the GTK main loop
	defer runtime.UnlockOSThread()
	logger := zerolog.New(io.Discard)
	g, err := New(&logger, &model.Config{}, make(chan bool))
	if err != nil {
		t.Fatal(err)
	}
	signings := make(chan string, 2)
	release := make(chan struct{})
	defer close(release)
	g.OnFileDrop(func(fileName, certSerial string) error {
		signings <- fileName + " " + certSerial
		<-release // the first signing is still running at the second click
		return nil
	})
	g.fileName = "test.pdf"
	g.certSerial = "01"
	signButton := findSignButton(t, g.mainWin)
	signButton.SetSensitive(true)

	signButton.Clicked()
	signButton.Clicked()

	for deadline := time.Now().Add(500 * time.Millisecond); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		for gtk.EventsPending() {
			gtk.MainIterationDo(false)
		}
	}
	if len(signings) != 1 {
		t.Fatalf("two clicks started %d signings, want 1", len(signings))
	}
	if signing := <-signings; signing != "test.pdf 01" {
		t.Errorf("signing got %q, want the dropped file and the selected certificate", signing)
	}
	if signButton.GetSensitive() {
		t.Error("the button must stay disabled until the next file is dropped")
	}
}

// findSignButton returns the only button of the main window.
func findSignButton(t *testing.T, window *gtk.Window) *gtk.Button {
	t.Helper()
	grid := window.GetChildren().Data().(*gtk.Widget)
	var button *gtk.Button
	(&gtk.Container{Widget: *grid}).GetChildren().Foreach(func(value any) {
		child := value.(*gtk.Widget)
		if name, _ := child.GetName(); name == "GtkButton" {
			button = &gtk.Button{Bin: gtk.Bin{Container: gtk.Container{Widget: *child}}}
		}
	})
	if button == nil {
		t.Fatal(`button "Sign file" not found`)
	}
	return button
}
