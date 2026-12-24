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
	serviceMode := flag.Bool("service", false, "run as LanDrive-Client Windows SCM service supervisor")
	daemonMode := flag.Bool("daemon", false, "run as LanDrive SYSTEM WinFsp mount daemon worker")
	stopEvent := flag.String("stop-event", "", "internal named SYSTEM-only event for graceful daemon stop")
	startService := flag.Bool("start-service", false, "elevated helper to start LanDrive-Client Windows service")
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
	if *serviceMode {
		if err := ui.RunServiceSupervisor(*cfgPath); err != nil {
			log.Fatalf("[FATAL] service supervisor failed: %v", err)
		}
		return
	}
	if *daemonMode {
		if err := ui.RunDaemonWorker(*cfgPath, *stopEvent); err != nil {
			log.Fatalf("[FATAL] daemon worker failed: %v", err)
		}
		return
	}
	if *startService {
		if err := vfs.StartClientServiceDirect(); err != nil {
			os.Exit(1)
		}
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

	// When launched elevated (e.g. right after an Admin installer), hand off to a non-elevated desktop shell token.
	// If LanDrive-Client SYSTEM service is installed, the desktop tray ALWAYS stays non-elevated.
	svcState := vfs.ClientServiceState()
	hasClientService := svcState != "NOT_INSTALLED" && svcState != "UNKNOWN"
	if !*cliMode && !*noDeelevate && vfs.IsProcessElevated() {
		preferElev := false
		if !hasClientService {
			if preCfg, err := config.Load(*cfgPath); err == nil {
				preferElev = preCfg.GetPreferElevated()
			}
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

	// Service Companion Mode: when LanDrive-Client Windows SYSTEM service is installed, attach our standard-user
	// tray & WebView2 UI directly to the background service instead of mounting drives inside the desktop session.
	if !*cliMode && hasClientService {
		if *minimized {
			// On Windows logon autostart (--minimized), NEVER trigger a UAC prompt:
			// attach immediately (or wait silently in the background WS loop until SCM finishes auto-starting LanDrive-Client).
			rt, _ := ui.WaitForServiceRuntime(3 * time.Second)
			ui.RunTrayCompanion(rt, true)
			return
		}
		// Interactive user launch: give SCM a short window if still booting before offering to start a stopped service.
		if rt, ok := ui.WaitForServiceRuntime(5 * time.Second); ok {
			ui.RunTrayCompanion(rt, false)
			return
		}
		if vfs.ClientServiceState() == "STOPPED" {
			if err := vfs.StartClientServiceElevated(); err == nil {
				if rt, ok := ui.WaitForServiceRuntime(12 * time.Second); ok {
					ui.RunTrayCompanion(rt, false)
					return
				}
			}
		}
		if rt, ok := ui.WaitForServiceRuntime(5 * time.Second); ok {
			ui.RunTrayCompanion(rt, false)
			return
		}
		ui.ShowInfoBox("LanDrive 后台服务未就绪", "检测到已安装 LanDrive-Client 系统服务，但当前未运行或尚未就绪。\r\n请在 Windows 服务管理器中启动「LanDrive Virtual Drive Service」或重新运行安装包修复。", true)
		return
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
