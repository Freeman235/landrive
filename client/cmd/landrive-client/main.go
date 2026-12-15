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
	"landrive/shared/protocol"
)

func main() {
	cfgPath := flag.String("config", "", "path to client.yaml")
	cliMode := flag.Bool("cli", false, "run in foreground CLI mode without system tray")
	inspectLock := flag.String("inspect-lock", "", "inspect/unlock file lock via running tray instance")
	unmountOnly := flag.Bool("unmount-exit", false, "helper flag for installer/uninstaller clean exit")
	srvFlag := flag.String("server", "", "override server host:port")
	shareFlag := flag.String("share", "", "override share name")
	userFlag := flag.String("user", "", "override username")
	passFlag := flag.String("pass", "", "override password")
	driveFlag := flag.String("drive", "", "override mount drive letter (e.g. Z:)")
	trustFPFlag := flag.String("trust-fp", "", "pre-trust server SHA-256 fingerprint hex")
	flag.Parse()

	if *unmountOnly {
		return
	}

	if *inspectLock != "" {
		if err := ui.SendInspectLockIPC(*inspectLock); err != nil {
			ui.ShowInfoBox("LanDrive 文件占用查看", err.Error()+"，请先启动并挂载 LanDrive 客户端。", true)
		}
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[FATAL] load client config failed: %v", err)
	}
	if *srvFlag != "" {
		cfg.ServerAddr = *srvFlag
	}
	if *shareFlag != "" {
		cfg.ShareName = *shareFlag
	}
	if *userFlag != "" {
		cfg.Username = *userFlag
	}
	if *driveFlag != "" {
		cfg.DriveLetter = config.NormalizeDriveLetter(*driveFlag)
	}
	if *trustFPFlag != "" {
		_ = cfg.SaveTrustedFingerprint(cfg.ServerAddr, *trustFPFlag)
	}

	mgr := vfs.NewMountManager(cfg)

	if *cliMode {
		mgr.OnTOFU = ui.ConfirmTOFUFingerprint
		mgr.OnFPMismatch = ui.AlertFingerprintMismatch
		mgr.OnLockConflict = func(ev protocol.LockConflictNotifyPush) {
			log.Printf("[LOCK CONFLICT] type=%s path=%s holder=%s(%s) requester=%s(%s) proc=%s(%d)",
				ev.ConflictType, ev.RelPath, ev.HolderUser, ev.HolderHost, ev.RequesterUser, ev.RequesterHost, ev.LocalProcessName, ev.LocalPID)
		}
		mgr.OnState = func(statusText string, _ bool) {
			log.Printf("[STATE] %s", statusText)
		}
		if err := mgr.Mount(*passFlag); err != nil {
			log.Fatalf("[FATAL] mount failed: %v", err)
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		mgr.Unmount()
		return
	}

	ui.RunTray(cfg, mgr)
}
