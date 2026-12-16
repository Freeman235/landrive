//go:build windows

package ui

import (
	"fmt"

	"github.com/getlantern/systray"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
)

// RunApp starts the local embedded UI server, system tray guardian, and native WebView2 (or browser fallback) main window.
func RunApp(cfg *config.ClientConfig, mgr *vfs.DriveManager, startMinimized bool) {
	uploader := upload.NewManager()
	console, err := NewWebConsole(cfg, mgr, uploader)
	if err != nil {
		ShowInfoBox("LanDrive 启动失败", "无法初始化本地控制面板："+err.Error(), true)
		return
	}
	win := NewAppWindow(console.URL())

	mgr.OnTOFU = ConfirmTOFUFingerprint
	mgr.OnFPMismatch = AlertFingerprintMismatch
	mgr.OnLockConflict = func(driveName, currentUser string, ev protocol.LockConflictNotifyPush) {
		ShowLockConflictBalloon(currentUser, ev)
	}
	mgr.OnChanged = func() {
		console.BroadcastDrives()
	}
	uploader.OnChange = func() {
		console.BroadcastUploads()
	}

	st := vfs.EnsureWinFspEnv()
	applog.Info("SYSTEM", "", "LanDrive v2.0 已启动，%s", st.DiagnosticMsg)

	systray.Run(func() {
		systray.SetIcon(AppIconBytes())
		systray.SetTitle("LanDrive")
		systray.SetTooltip("LanDrive 多协议网络磁盘客户端")

		mOpen := systray.AddMenuItem("打开主界面", "显示 LanDrive 磁盘管理主窗口")
		mStatus := systray.AddMenuItem("已连接 0 个磁盘", "当前已挂载磁盘数量")
		mStatus.Disable()
		systray.AddSeparator()

		mConnectAll := systray.AddMenuItem("连接全部磁盘", "挂载所有已配置的磁盘")
		mDisconnectAll := systray.AddMenuItem("断开全部磁盘", "安全卸载所有已挂载的虚拟盘符")
		systray.AddSeparator()

		mOpenBrowser := systray.AddMenuItem("在浏览器中打开控制台", "使用系统默认浏览器打开本地控制面板")
		mQuit := systray.AddMenuItem("退出 LanDrive", "安全卸载所有虚拟盘符并退出程序")

		origChanged := mgr.OnChanged
		mgr.OnChanged = func() {
			if origChanged != nil {
				origChanged()
			}
			cnt := mgr.ConnectedCount()
			total := len(cfg.ListDrives())
			label := fmt.Sprintf("已连接 %d / %d 个磁盘", cnt, total)
			mStatus.SetTitle(label)
			systray.SetTooltip("LanDrive - " + label)
		}
		mgr.OnChanged()

		// Auto-mount configured drives on startup.
		mgr.ConnectAutoMounts()

		if !startMinimized {
			win.Show()
		}

		go func() {
			for {
				select {
				case <-mOpen.ClickedCh:
					win.Show()
				case <-mConnectAll.ClickedCh:
					mgr.ConnectAll()
				case <-mDisconnectAll.ClickedCh:
					mgr.DisconnectAll()
				case <-mOpenBrowser.ClickedCh:
					OpenShellTarget(console.URL())
				case <-mQuit.ClickedCh:
					CleanupBalloonIcon()
					mgr.DisconnectAll()
					console.Close()
					systray.Quit()
					return
				}
			}
		}()
	}, func() {
		CleanupBalloonIcon()
		mgr.DisconnectAll()
		console.Close()
	})
}
