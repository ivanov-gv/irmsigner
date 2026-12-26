package regress

import (
	"context"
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

const sendWMDeleteWindowScript = `
import ctypes, sys

class ClientMessageData(ctypes.Union):
    _fields_ = [("b", ctypes.c_char * 20), ("s", ctypes.c_short * 10), ("l", ctypes.c_long * 5)]

class ClientMessageEvent(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", ctypes.c_int),
                ("display", ctypes.c_void_p), ("window", ctypes.c_ulong), ("message_type", ctypes.c_ulong),
                ("format", ctypes.c_int), ("data", ClientMessageData)]

class XEvent(ctypes.Union):
    _fields_ = [("type", ctypes.c_int), ("client_message", ClientMessageEvent), ("pad", ctypes.c_long * 24)]

x11 = ctypes.CDLL("libX11.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
x11.XInternAtom.restype = ctypes.c_ulong
x11.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.POINTER(XEvent)]
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

display = x11.XOpenDisplay(None)
if not display:
    raise RuntimeError("could not open the X11 display")
event = XEvent()
event.client_message.type = 33
event.client_message.window = int(sys.argv[1], 16)
event.client_message.message_type = x11.XInternAtom(display, b"WM_PROTOCOLS", 0)
event.client_message.format = 32
event.client_message.data.l[0] = x11.XInternAtom(display, b"WM_DELETE_WINDOW", 0)
if not x11.XSendEvent(display, event.client_message.window, 0, 0, ctypes.byref(event)):
    raise RuntimeError("could not send WM_DELETE_WINDOW")
x11.XSync(display, 0)
x11.XCloseDisplay(display)
`

func TestBusyPortMessageClosesProgram(t *testing.T) {
	busyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busyListener.Close()
	process := startAppProcess(t, busyListener.Addr().String(), filepath.Join(t.TempDir(), "missing-pkcs11-driver.so"))

	require.Eventually(t, func() bool {
		return process.isRunning() && hasX11Window("IRMSigner Fatal error") && process.logContains("address already in use")
	}, 10*time.Second, 50*time.Millisecond, "a busy listener should show the fatal-error window while the program is running")
	windowID, found := x11WindowID("IRMSigner Fatal error")
	require.True(t, found, "the fatal-error window should still be visible")
	closeWindowContext, cancelCloseWindow := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelCloseWindow()
	closeWindowCommand := exec.CommandContext(closeWindowContext, "python3", "-c", sendWMDeleteWindowScript, windowID)
	closeWindowOutput, err := closeWindowCommand.CombinedOutput()
	require.NoError(t, err, "send WM_DELETE_WINDOW to the fatal-error window: %s", closeWindowOutput)
	require.Eventually(t, func() bool {
		select {
		case <-process.completed:
			return true
		default:
			return false
		}
	}, 5*time.Second, 50*time.Millisecond, "closing the fatal-error window should end the program")
	assert.NoError(t, process.waitErr, "the program should exit with code 0 after the fatal-error window closes")
}

func TestMissingDriverShowsErrorWindowAtStartup(t *testing.T) {
	missingDriver := filepath.Join(t.TempDir(), "missing-pkcs11-driver.so")
	process := startAppProcess(t, "127.0.0.1:0", missingDriver)
	require.Eventually(t, func() bool {
		return process.isRunning() && hasX11Window("IRMSigner Error") && process.logContains("failed to load PKCS11 library")
	}, 10*time.Second, 50*time.Millisecond, "a missing PKCS#11 driver should display an error window during startup")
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
			select {
			case <-process.completed:
			case <-time.After(5 * time.Second):
				t.Error("test program did not exit after SIGKILL")
			}
			t.Error("test program did not exit after SIGTERM")
		}
	})
	return process
}

func hasX11Window(title string) bool {
	_, found := x11WindowID(title)
	return found
}

func x11WindowID(title string) (string, bool) {
	commandContext, cancelCommand := context.WithTimeout(context.Background(), time.Second)
	defer cancelCommand()
	output, err := exec.CommandContext(commandContext, "xwininfo", "-root", "-tree").CombinedOutput()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.Contains(line, `"`+title+`"`) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			return fields[0], true
		}
	}
	return "", false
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
