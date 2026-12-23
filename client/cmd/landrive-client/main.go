//go:build windows

package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"landrive/client/internal/config"
	"landrive/client/internal/ui"
	"landrive/client/internal/vfs"
)

func main() {
	cfgPath := flag.String("config", "", "path to client.yaml")
	minimized := flag.Bool("minimized", false, "start silently in system tray")
	cliMode := flag.Bool("cli", false, "run headless CLI mode without GUI/tray")
	unmountOnly := flag.Bool("unmount-exit", false, "helper flag for installer clean exit")
	repairWinFsp := flag.Bool("repair-winfsp", false, "elevated helper to repair WinFsp service & WoW64 network provider")
	noDeelevate := flag.Bool("no-deelevate", false, "do not automatically drop UAC elevation")
	waitExitPID := flag.Int("wait-exit-pid", 0, "wait for previous instance PID to exit before acquiring single-instance lock")
	flag.Parse()

	if *unmountOnly {
		return
	}
	if *repairWinFsp {
		if err := vfs.RepairWinFspElevated(); err != nil {
			os.Exit(1)
		}
		return
	}

	// CRITICAL FIX for "mounted drive invisible in File Explorer until reboot":
	// When launched elevated (e.g. right after an Admin installer), WinFsp mounts drives in the Admin LUID
	// which standard File Explorer cannot see. Automatically hand off to a non-elevated desktop shell token.
	if !*cliMode && !*noDeelevate && vfs.IsProcessElevated() {
		if vfs.TryRelaunchNonElevated(os.Args[1:]...) {
			return
		}
	}

	if *waitExitPID > 0 {
		vfs.WaitForPIDExit(*waitExitPID, 15*time.Second)
	}

	// Ensure WinFsp DLL search directory is registered immediately so mounting works right after installation without reboot.
	vfs.EnsureWinFspEnv()

	if !*cliMode {
		releaseSingle, ok := ui.AcquireSingleInstance()
		if !ok {
			return
		}
		defer releaseSingle()
	}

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
		mgr.Close()
		return
	}

	ui.RunApp(cfg, mgr, *minimized)
}
