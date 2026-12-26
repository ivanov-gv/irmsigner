package regress

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gotk3/gotk3/gdk"
	"github.com/gotk3/gotk3/glib"
	"github.com/gotk3/gotk3/gtk"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mannulus-immortalis/irmsigner/internal/gui"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

var (
	applicationGUI    model.GUI
	testProgram       string
	testRepositoryDir string
)

func TestMain(testingMain *testing.M) {
	runtime.LockOSThread()
	var err error
	testCertificateRecord, err = makeTestCertificate(testCertificateSerialNumber, testCertificateCommonName, testCertificateKeyID, 19)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create regression test certificate: %v\n", err)
		os.Exit(1)
	}
	buildDirectory, err := os.MkdirTemp("", "irmsigner-regress-build-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create test build directory: %v\n", err)
		os.Exit(1)
	}
	testRepositoryDir, err = filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve repository directory: %v\n", err)
		_ = os.RemoveAll(buildDirectory)
		os.Exit(1)
	}
	testProgram = filepath.Join(buildDirectory, "irmsigner")
	buildProgram := exec.Command("go", "build", "-o", testProgram, "./cmd/irmsigner")
	buildProgram.Dir = testRepositoryDir
	if output, err := buildProgram.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build app for process regressions: %v\n%s\n", err, output)
		_ = os.RemoveAll(buildDirectory)
		os.Exit(1)
	}

	logger := zerolog.New(io.Discard)
	applicationGUI, err = gui.New(&logger, &model.Config{}, make(chan bool))
	if err != nil {
		fmt.Fprintf(os.Stderr, "create regression test window: %v\n", err)
		_ = os.RemoveAll(buildDirectory)
		os.Exit(1)
	}
	testResults := make(chan int, 1)
	go func() {
		testResults <- testingMain.Run()
		glib.IdleAdd(gtk.MainQuit)
	}()
	gtk.Main()
	exitCode := <-testResults
	_ = os.RemoveAll(buildDirectory)
	os.Exit(exitCode)
}

func TestSignButtonIsInactiveAfterSigning(t *testing.T) {
	_, buttonInactive := dropAndSignFile(t, "signed.pdf")
	assert.True(t, buttonInactive, "the Sign file button must be inactive once signing finishes")
}

func TestFileDropPreservesPlusInFilename(t *testing.T) {
	droppedPath, _ := dropAndSignFile(t, "a+b.pdf")
	assert.Equal(t, "a+b.pdf", filepath.Base(droppedPath))
}

func TestSelectionLossAfterRefreshDisablesSignButton(t *testing.T) {
	dropResults := make(chan fileDropResult, 1)
	prepareFileDrop(t, "selection-refresh.pdf", recordFileDrop(dropResults))
	require.Eventually(t, func() bool {
		return signButtonSensitive(t)
	}, 3*time.Second, 20*time.Millisecond, "a selected certificate and dropped file should enable signing")
	t.Cleanup(func() {
		if !signButtonSensitive(t) {
			return
		}
		clickSignButton(t)
		select {
		case <-dropResults:
		case <-time.After(3 * time.Second):
			t.Error("test cleanup could not clear the pending dropped-file state")
		}
		closeWindowByTitle(t, "IRMSigner Signed")
	})
	replacementCertificate, err := makeTestCertificate(testReplacementSerialNumber, testReplacementCertificateCommonName, testReplacementCertificateKeyID, 20)
	require.NoError(t, err)
	applicationGUI.UpdateList([]*model.Certificate{replacementCertificate})
	assert.Eventually(t, func() bool {
		return selectedCertificateCount(t) == 0
	}, 3*time.Second, 20*time.Millisecond, "refreshing the list should clear the prior row selection")
	assert.Eventually(t, func() bool {
		return !signButtonSensitive(t)
	}, 3*time.Second, 20*time.Millisecond, "signing must be disabled when the previously selected certificate disappears")
}

func TestPasswordWindowCloseReturnsEmpty(t *testing.T) {
	passwordResult := make(chan string, 1)
	go func() {
		passwordResult <- applicationGUI.RequestPass("sanitized regression certificate")
	}()
	require.Eventually(t, func() bool {
		return windowByTitle(t, "IRMSigner password") != nil
	}, 3*time.Second, 20*time.Millisecond, "the PIN prompt should open")
	passwordWindow := windowByTitle(t, "IRMSigner password")
	require.NotNil(t, passwordWindow)
	onGTK(t, passwordWindow.Close)
	select {
	case password := <-passwordResult:
		assert.Empty(t, password, "closing the PIN window must cancel the prompt")
	case <-time.After(3 * time.Second):
		assert.Fail(t, "RequestPass remained blocked after the password window was closed")
	}
}

type fileDropResult struct {
	fileName   string
	certSerial string
}

func dropAndSignFile(t *testing.T, fileName string) (string, bool) {
	t.Helper()
	dropResults := make(chan fileDropResult, 1)
	prepareFileDrop(t, fileName, recordFileDrop(dropResults))
	clickSignButton(t)
	var dropResult fileDropResult
	select {
	case dropResult = <-dropResults:
	case <-time.After(3 * time.Second):
		t.Fatal("the Sign file button did not invoke the registered signing callback")
	}
	assert.Equal(t, testCertificateRecord.SerialNumber, dropResult.certSerial)
	require.Eventually(t, func() bool {
		return !signButtonSensitive(t)
	}, 3*time.Second, 20*time.Millisecond, "the Sign file button must be disabled after the callback completes")
	require.Eventually(t, func() bool {
		return windowByTitle(t, "IRMSigner Signed") != nil
	}, 3*time.Second, 20*time.Millisecond, "successful signing should produce the normal result window")
	closeWindowByTitle(t, "IRMSigner Signed")
	t.Logf("dropped and signed %q", dropResult.fileName)
	return dropResult.fileName, !signButtonSensitive(t)
}

func prepareFileDrop(t *testing.T, filePath string, callback model.FileDropFunc) string {
	t.Helper()
	if !filepath.IsAbs(filePath) {
		filePath = filepath.Join(t.TempDir(), filePath)
		require.NoError(t, os.WriteFile(filePath, []byte("sanitized dropped PDF"), 0o600))
	} else {
		_, err := os.Stat(filePath)
		require.NoError(t, err)
	}
	if callback != nil {
		onGTK(t, func() {
			applicationGUI.OnFileDrop(callback)
		})
	}
	applicationGUI.UpdateList([]*model.Certificate{testCertificate()})
	var selectionErr error
	onGTK(t, func() {
		mainWindow := windowWithTitlePrefix(t, "IRMSigner v")
		if mainWindow == nil {
			selectionErr = fmt.Errorf("main application window was not found")
			return
		}
		mainWidget := &mainWindow.Widget
		treeWidget := findWidget(mainWidget, func(widget *gtk.Widget) bool {
			widgetName, _ := widget.GetName()
			return widgetName == "GtkTreeView"
		})
		if treeWidget == nil {
			selectionErr = fmt.Errorf("certificate tree view was not found")
			return
		}
		treeView := &gtk.TreeView{Container: gtk.Container{Widget: *treeWidget}}
		selection, err := treeView.GetSelection()
		if err != nil {
			selectionErr = err
			return
		}
		firstRow, err := gtk.TreePathNewFromString("0")
		if err != nil {
			selectionErr = err
			return
		}
		selection.SelectPath(firstRow)
	})
	require.NoError(t, selectionErr)
	require.NoError(t, emitFileDrop(t, filePath))
	assert.Eventually(t, func() bool {
		return signButtonSensitive(t)
	}, 3*time.Second, 20*time.Millisecond, "the real drag-data-received signal should accept the dropped file")
	return filePath
}

func recordFileDrop(dropResults chan<- fileDropResult) model.FileDropFunc {
	return func(droppedFileName, certSerial string) error {
		dropResults <- fileDropResult{fileName: droppedFileName, certSerial: certSerial}
		return nil
	}
}

func clickSignButton(t *testing.T) {
	t.Helper()
	onGTK(t, func() {
		mainWindow := windowWithTitlePrefix(t, "IRMSigner v")
		if mainWindow == nil {
			return
		}
		_, signButton := findSignButton(&mainWindow.Widget)
		if signButton != nil {
			signButton.Clicked()
		}
	})
}

func emitFileDrop(t *testing.T, filePath string) error {
	t.Helper()
	xdotoolPath, err := exec.LookPath("xdotool")
	if err != nil {
		t.Skip("file-drop regression requires xdotool (Ubuntu package xdotool)")
	}
	fileURI := (&url.URL{Scheme: "file", Path: filePath}).String() + "\r\n"
	var sourceWindow *gtk.Window
	var sourceWindowErr error
	onGTK(t, func() {
		mainWindow := windowWithTitlePrefix(t, "IRMSigner v")
		if mainWindow == nil {
			sourceWindowErr = fmt.Errorf("main application window was not found")
			return
		}
		mainWindow.Move(20, 20)
		mainWindow.Resize(700, 500)
		sourceWindow, sourceWindowErr = gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
		if sourceWindowErr != nil {
			return
		}
		sourceWindow.SetTitle("IRMSigner regression drag source")
		sourceWindow.SetDefaultSize(200, 100)
		sourceWindow.Move(1000, 800)
		sourceButton, err := gtk.ButtonNewWithLabel("Drag regression PDF")
		if err != nil {
			sourceWindowErr = err
			return
		}
		dragTarget, err := gtk.TargetEntryNew("text/uri-list", gtk.TARGET_SAME_APP, 0)
		if err != nil {
			sourceWindowErr = err
			return
		}
		sourceButton.DragSourceSet(gdk.BUTTON1_MASK, []gtk.TargetEntry{*dragTarget}, gdk.ACTION_COPY)
		sourceButton.Connect("drag-data-get", func(_ *gtk.Button, _ *gdk.DragContext, selectionData *gtk.SelectionData, _ uint, _ uint) {
			selectionData.SetURIs([]string{fileURI})
		})
		sourceWindow.Add(sourceButton)
		sourceWindow.ShowAll()
	})
	if sourceWindowErr != nil {
		return sourceWindowErr
	}
	command := exec.Command(xdotoolPath, "mousemove", "--sync", "1100", "850", "mousedown", "1", "mousemove", "--sync", "350", "250", "mouseup", "1")
	output, err := command.CombinedOutput()
	onGTK(t, sourceWindow.Close)
	if err != nil {
		return fmt.Errorf("run xdotool drag: %w: %s", err, output)
	}
	return nil
}

func signButtonSensitive(t *testing.T) bool {
	t.Helper()
	active := false
	onGTK(t, func() {
		mainWindow := windowWithTitlePrefix(t, "IRMSigner v")
		if mainWindow == nil {
			return
		}
		_, signButton := findSignButton(&mainWindow.Widget)
		if signButton != nil {
			active = signButton.GetSensitive()
		}
	})
	return active
}

func selectedCertificateCount(t *testing.T) int {
	t.Helper()
	selectedCount := 0
	onGTK(t, func() {
		mainWindow := windowWithTitlePrefix(t, "IRMSigner v")
		if mainWindow == nil {
			return
		}
		treeWidget := findWidget(&mainWindow.Widget, func(widget *gtk.Widget) bool {
			widgetName, _ := widget.GetName()
			return widgetName == "GtkTreeView"
		})
		if treeWidget == nil {
			return
		}
		treeView := &gtk.TreeView{Container: gtk.Container{Widget: *treeWidget}}
		selection, err := treeView.GetSelection()
		if err == nil {
			selectedCount = selection.CountSelectedRows()
		}
	})
	return selectedCount
}

func closeWindow(t *testing.T, window *gtk.Window) {
	t.Helper()
	onGTK(t, window.Close)
}

func closeWindowByTitle(t *testing.T, title string) {
	t.Helper()
	onGTK(t, func() {
		if window := findWindowByTitle(title); window != nil {
			window.Close()
		}
	})
}

func onGTK(t *testing.T, callback func()) {
	t.Helper()
	completed := make(chan struct{})
	glib.IdleAdd(func() bool {
		callback()
		close(completed)
		return false
	})
	select {
	case <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("GTK event loop did not run the requested callback")
	}
}

func windowByTitle(t *testing.T, title string) *gtk.Window {
	t.Helper()
	var foundWindow *gtk.Window
	onGTK(t, func() {
		foundWindow = findWindowByTitle(title)
	})
	return foundWindow
}

func findWindowByTitle(title string) *gtk.Window {
	var foundWindow *gtk.Window
	gtk.WindowListToplevels().Foreach(func(value any) {
		window, ok := value.(*gtk.Window)
		if !ok || foundWindow != nil {
			return
		}
		windowTitle, _ := window.GetTitle()
		if windowTitle == title {
			foundWindow = window
		}
	})
	return foundWindow
}

func windowWithTitlePrefix(t *testing.T, prefix string) *gtk.Window {
	t.Helper()
	var foundWindow *gtk.Window
	gtk.WindowListToplevels().Foreach(func(value any) {
		window, ok := value.(*gtk.Window)
		if !ok || foundWindow != nil {
			return
		}
		windowTitle, _ := window.GetTitle()
		if strings.HasPrefix(windowTitle, prefix) {
			foundWindow = window
		}
	})
	return foundWindow
}

func windowContainingText(t *testing.T, text string) *gtk.Window {
	t.Helper()
	var foundWindow *gtk.Window
	onGTK(t, func() {
		gtk.WindowListToplevels().Foreach(func(value any) {
			window, ok := value.(*gtk.Window)
			if !ok || foundWindow != nil {
				return
			}
			if strings.Contains(widgetText(&window.Widget), text) {
				foundWindow = window
			}
		})
	})
	return foundWindow
}

func widgetText(widget *gtk.Widget) string {
	var text strings.Builder
	widgetName, _ := widget.GetName()
	if widgetName == "GtkLabel" {
		label, err := gtk.WidgetToLabel(widget)
		if err == nil {
			labelText, _ := label.GetText()
			text.WriteString(labelText)
		}
	}
	for _, child := range widgetChildren(widget) {
		text.WriteString(widgetText(child))
	}
	return text.String()
}

func findWidget(widget *gtk.Widget, matches func(*gtk.Widget) bool) *gtk.Widget {
	if matches(widget) {
		return widget
	}
	for _, child := range widgetChildren(widget) {
		if foundWidget := findWidget(child, matches); foundWidget != nil {
			return foundWidget
		}
	}
	return nil
}

func findSignButton(widget *gtk.Widget) (*gtk.Grid, *gtk.Button) {
	widgetName, _ := widget.GetName()
	if widgetName == "GtkGrid" {
		buttonWidget := findWidget(widget, func(candidate *gtk.Widget) bool {
			candidateName, _ := candidate.GetName()
			if candidateName != "GtkButton" {
				return false
			}
			button := &gtk.Button{Bin: gtk.Bin{Container: gtk.Container{Widget: *candidate}}}
			buttonLabel, _ := button.GetLabel()
			return buttonLabel == "Sign file"
		})
		if buttonWidget != nil {
			grid := &gtk.Grid{Container: gtk.Container{Widget: *widget}}
			button := &gtk.Button{Bin: gtk.Bin{Container: gtk.Container{Widget: *buttonWidget}}}
			return grid, button
		}
	}
	for _, child := range widgetChildren(widget) {
		if foundGrid, foundButton := findSignButton(child); foundGrid != nil {
			return foundGrid, foundButton
		}
	}
	return nil, nil
}

func widgetChildren(widget *gtk.Widget) []*gtk.Widget {
	widgetName, _ := widget.GetName()
	switch widgetName {
	case "GtkWindow", "GtkGrid", "GtkTreeView", "GtkScrolledWindow", "GtkBox":
	default:
		return nil
	}
	var children []*gtk.Widget
	(&gtk.Container{Widget: *widget}).GetChildren().Foreach(func(value any) {
		child, ok := value.(*gtk.Widget)
		if ok {
			children = append(children, child)
		}
	})
	return children
}
