package regress

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func TestBusyPortKeepsProgramOpen(t *testing.T) {
	busyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busyListener.Close()
	process := startAppProcess(t, busyListener.Addr().String(), filepath.Join(t.TempDir(), "missing-pkcs11-driver.so"))

	require.Eventually(t, func() bool {
		return process.isRunning() && hasX11Window("IRMSigner Error") && process.logContains("address already in use")
	}, 10*time.Second, 50*time.Millisecond, "a busy listener should leave the program running with its error window visible")
	assertAccessibleWindowText(t, "IRMSigner Error", "already running")
	assert.True(t, process.isRunning(), "the built program must remain open after a bind error")
	process.stopBySIGTERM(t)
}

func TestMissingDriverShowsErrorWindowAtStartup(t *testing.T) {
	missingDriver := filepath.Join(t.TempDir(), "missing-pkcs11-driver.so")
	process := startAppProcess(t, "127.0.0.1:0", missingDriver)
	require.Eventually(t, func() bool {
		return process.isRunning() && hasX11Window("IRMSigner Error") && process.logContains("failed to load PKCS11 library")
	}, 10*time.Second, 50*time.Millisecond, "a missing PKCS#11 driver should display an error window during startup")
	assertAccessibleWindowText(t, "IRMSigner Error", "failed to load PKCS11 library")
	process.stop(t)
}

func startAppProcess(t *testing.T, listenAddress, driverPath string) *appProcess {
	t.Helper()
	configurationDirectory := t.TempDir()
	configurationContents, err := os.ReadFile(filepath.Join(testRepositoryDir, "config.yml"))
	require.NoError(t, err)
	var applicationConfig model.Config
	require.NoError(t, yaml.Unmarshal(configurationContents, &applicationConfig))
	applicationConfig.Listen = listenAddress
	applicationConfig.Pkcs11Lib = driverPath
	applicationConfig.StampBg = filepath.Join(testRepositoryDir, applicationConfig.StampBg)
	applicationConfig.Font = filepath.Join(testRepositoryDir, applicationConfig.Font)
	configuration, err := yaml.Marshal(applicationConfig)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(configurationDirectory, "config.yml"), configuration, 0o600))
	logPath := filepath.Join(configurationDirectory, "app.log")
	logFile, err := os.Create(logPath)
	require.NoError(t, err)
	command := exec.Command(testProgram)
	command.Dir = configurationDirectory
	command.Env = append(os.Environ(), "GDK_BACKEND=x11")
	command.Stdout = logFile
	command.Stderr = logFile
	require.NoError(t, command.Start())
	require.NoError(t, logFile.Close())
	process := &appProcess{command: command, completed: make(chan struct{}), logPath: logPath}
	go func() {
		process.waitErr = command.Wait()
		close(process.completed)
	}()
	t.Cleanup(func() {
		select {
		case <-process.completed:
			return
		default:
		}
		if signalErr := command.Process.Signal(syscall.SIGTERM); signalErr != nil && !errors.Is(signalErr, os.ErrProcessDone) {
			t.Errorf("send SIGTERM to test program: %v", signalErr)
		}
		select {
		case <-process.completed:
		case <-time.After(5 * time.Second):
			_ = command.Process.Kill()
			<-process.completed
			t.Error("test program did not exit after SIGTERM")
		}
	})
	return process
}

func hasX11Window(title string) bool {
	output, err := exec.Command("xwininfo", "-root", "-tree").CombinedOutput()
	return err == nil && strings.Contains(string(output), `"`+title+`"`)
}

func assertAccessibleWindowText(t *testing.T, title, text string) {
	t.Helper()
	var pythonPath string
	for _, candidate := range []string{"python3", "/usr/bin/python3"} {
		availablePath, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		if _, err := exec.Command(availablePath, "-c", "import pyatspi").CombinedOutput(); err == nil {
			pythonPath = availablePath
			break
		}
	}
	if pythonPath == "" {
		t.Log("GTK message text was not inspected: install Ubuntu package python3-pyatspi")
		return
	}
	accessibilityQuery := `
import sys
import time
import pyatspi

title, expected_text = sys.argv[1:]

def contains_text(accessible):
    try:
        if expected_text in (accessible.name or ""):
            return True
        child_count = accessible.childCount
    except Exception:
        return False
    for child_index in range(child_count):
        try:
            child = accessible.getChildAtIndex(child_index)
        except Exception:
            continue
        if contains_text(child):
            return True
    return False

deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    for application in pyatspi.Registry.getDesktop(0):
        for child_index in range(application.childCount):
            try:
                window = application.getChildAtIndex(child_index)
                if window.name == title and contains_text(window):
                    sys.exit(0)
            except Exception:
                continue
    time.sleep(0.05)
sys.exit(1)
`
	command := exec.Command(pythonPath, "-c", accessibilityQuery, title, text)
	output, err := command.CombinedOutput()
	assert.NoError(t, err, "GTK window %q should contain %q: %s", title, text, output)
}

type appProcess struct {
	command   *exec.Cmd
	completed chan struct{}
	waitErr   error
	logPath   string
}

func (process *appProcess) isRunning() bool {
	select {
	case <-process.completed:
		return false
	default:
		return true
	}
}

func (process *appProcess) logContains(text string) bool {
	output, err := os.ReadFile(process.logPath)
	return err == nil && strings.Contains(string(output), text)
}

func (process *appProcess) stop(t *testing.T) {
	t.Helper()
	require.NoError(t, process.command.Process.Signal(syscall.SIGTERM))
	select {
	case <-process.completed:
		assert.NoError(t, process.waitErr, "the program should shut down cleanly on SIGTERM")
	case <-time.After(5 * time.Second):
		t.Fatal("the program did not stop after SIGTERM")
	}
}

func (process *appProcess) stopBySIGTERM(t *testing.T) {
	t.Helper()
	require.NoError(t, process.command.Process.Signal(syscall.SIGTERM))
	select {
	case <-process.completed:
		var exitError *exec.ExitError
		require.ErrorAs(t, process.waitErr, &exitError)
		waitStatus, ok := exitError.Sys().(syscall.WaitStatus)
		require.True(t, ok, "the process should expose its signal exit status")
		assert.True(t, waitStatus.Signaled())
		assert.Equal(t, syscall.SIGTERM, waitStatus.Signal())
	case <-time.After(5 * time.Second):
		t.Fatal("the program did not stop after SIGTERM")
	}
}
