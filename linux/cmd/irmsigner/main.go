package main

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	_ "github.com/joho/godotenv/autoload"
	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/api"
	"github.com/mannulus-immortalis/irmsigner/internal/config"
	"github.com/mannulus-immortalis/irmsigner/internal/cryptoservice"
	"github.com/mannulus-immortalis/irmsigner/internal/gui"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/mannulus-immortalis/irmsigner/linux/internal/replug"
	"github.com/mannulus-immortalis/irmsigner/linux/internal/tokenlogin"
)

func init() {
	// macOS requires all UI (Cocoa/NSWindow) calls on the main OS thread.
	runtime.LockOSThread()
}

// Based on the author's cmd/irmsigner/irmsigner.go; keep its startup and shutdown order.
func main() {
	var err error
	log := zerolog.New(os.Stdout).With().Timestamp().Logger()

	log.Info().Str("Version", model.Version).Msg("IRMSigner is starting")

	cfg, err := config.LoadConfig("config.yml")
	if err != nil {
		log.Err(err).Msg("Config load failed")
		return
	}

	// Crypto
	crypto, err := cryptoservice.New(cfg)
	if err != nil {
		log.Err(err).Msg("Crypto init failed")
		return
	}
	cryptoWithTokenLogin := tokenlogin.New(crypto, cfg.Pkcs11Lib)

	// GUI
	guiStopChan := make(chan bool)
	gui, err := gui.New(&log, cfg, guiStopChan)
	if err != nil {
		log.Err(err).Msg("GUI init failed")
		return
	}
	guiWithCertificateList := replug.NewGUI(gui, log)
	replugContext, stopReplug := context.WithCancel(context.Background())
	defer stopReplug()
	replug.Start(replugContext, &log, cryptoWithTokenLogin, guiWithCertificateList)

	// setup API
	api := api.New(&log, cfg, cryptoWithTokenLogin, guiWithCertificateList)

	// run server in background
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- api.Run(cfg.Listen)
	}()

	log.Info().Str("Port", cfg.Listen).Msg("Listening...")

	// Handle OS signals and lifecycle events in a background goroutine so
	// the main goroutine (pinned to the main OS thread) can run the GTK loop.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-guiStopChan:
			log.Info().Msg("gui closed")
			api.Close()
		case err = <-serverErrors:
			log.Err(err).Msg("received server error")
			signal.Reset()
			gui.ShowMessage("The port is taken, IRMS won't be able to connect.\nIs another instance of IRMSigner already running?\n\n"+err.Error(), "Fatal error")
		case <-sig:
			log.Info().Msg("received shutdown signal")
			gui.Stop()
			api.Close()
		}
	}()

	// Run the GTK event loop on the main OS thread (required by macOS).
	gui.Run()
}
