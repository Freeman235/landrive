//go:build windows

package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"landrive/client/internal/config"
	"landrive/client/internal/ui"
	"landrive/client/internal/vfs"
)

func main() {
	cfgPath := flag.String("config", "", "path to client.yaml")
	minimized := flag.Bool("minimized", false, "start silently in system tray")
	cliMode := flag.Bool("cli", false, "run headless CLI mode without GUI/tray")
	unmountOnly := flag.Bool("unmount-exit", false, "helper flag for installer clean exit")
	flag.Parse()

	if *unmountOnly {
		return
	}

	// Ensure WinFsp DLL search directory is registered immediately so mounting works right after installation without reboot.
	vfs.EnsureWinFspEnv()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[FATAL] load client config failed: %v", err)
	}

	mgr := vfs.NewDriveManager(cfg)

	if *cliMode {
		mgr.OnTOFU = ui.ConfirmTOFUFingerprint
		mgr.OnFPMismatch = ui.AlertFingerprintMismatch
		mgr.ConnectAutoMounts()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		mgr.DisconnectAll()
		return
	}

	ui.RunApp(cfg, mgr, *minimized)
}
