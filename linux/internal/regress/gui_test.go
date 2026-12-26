package regress

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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
	gin.SetMode(gin.TestMode)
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
	buildContext, cancelBuild := context.WithTimeout(context.Background(), 2*time.Minute)
	buildProgram := exec.CommandContext(buildContext, "go", "build", "-o", testProgram, "./cmd/irmsigner")
	buildProgram.Dir = testRepositoryDir
	buildOutput, buildErr := buildProgram.CombinedOutput()
	cancelBuild()
	if buildErr != nil {
		fmt.Fprintf(os.Stderr, "build app for process regressions (two-minute limit): %v\n%s\n", buildErr, buildOutput)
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
