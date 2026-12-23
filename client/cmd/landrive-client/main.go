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
	mirrorDrive := flag.String("mirror-drive", "", "internal helper to mirror a network drive letter into standard desktop user session")
	unmirrorDrive := flag.String("unmirror-drive", "", "internal helper to remove a mirrored network drive letter from standard desktop user session")
	mirrorTarget := flag.String("mirror-target", "", "raw NT device target path for --mirror-drive/--unmirror-drive")
	flag.Parse()

	if *unmountOnly {
		return
	}
	if *mirrorDrive != "" {
		if err := vfs.DefineDosDeviceRaw(*mirrorDrive, *mirrorTarget, false); err != nil {
			os.Exit(1)
		}
		vfs.NotifyExplorerDriveAdded(*mirrorDrive)
		return
	}
	if *unmirrorDrive != "" {
		_ = vfs.DefineDosDeviceRaw(*unmirrorDrive, *mirrorTarget, true)
		vfs.NotifyExplorerDriveRemoved(*unmirrorDrive)
		return
	}
	if *repairWinFsp {
		if err := vfs.RepairWinFspElevated(); err != nil {
			os.Exit(1)
		}
		return
	}

	// CRITICAL FIX for "mounted drive invisible in File Explorer until reboot":
	// When launched elevated (e.g. right after an Admin installer), hand off to a non-elevated desktop shell token
	// UNLESS the user explicitly opted into elevated Mount Manager mode (prefer_elevated=true) or passed --no-deelevate.
	if !*cliMode && !*noDeelevate && vfs.IsProcessElevated() {
		preferElev := false
		if preCfg, err := config.Load(*cfgPath); err == nil {
			preferElev = preCfg.GetPreferElevated()
		}
		if !preferElev && vfs.TryRelaunchNonElevated(os.Args[1:]...) {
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
