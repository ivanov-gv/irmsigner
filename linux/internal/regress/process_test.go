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

func TestBusyPortKeepsProgramOpen(t *testing.T) {
	busyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busyListener.Close()
	process := startAppProcess(t, busyListener.Addr().String(), filepath.Join(t.TempDir(), "missing-pkcs11-driver.so"))

	require.Eventually(t, func() bool {
		return process.isRunning() && hasX11Window("IRMSigner Error") && process.logContains("address already in use")
	}, 10*time.Second, 50*time.Millisecond, "a busy listener should leave the program running with its error window visible")
	assert.True(t, process.isRunning(), "the built program must remain open after a bind error")
	process.stopBySIGTERM(t)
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
	commandContext, cancelCommand := context.WithTimeout(context.Background(), time.Second)
	defer cancelCommand()
	output, err := exec.CommandContext(commandContext, "xwininfo", "-root", "-tree").CombinedOutput()
	return err == nil && strings.Contains(string(output), `"`+title+`"`)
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
