//go:build windows

package ui

import (
	"fmt"

	"github.com/getlantern/systray"
	"landrive/client/internal/config"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
)

// RunTray launches the Windows 7/10/11 system tray guardian with CR-01 conflict notifications and admin lock manager.
func RunTray(cfg *config.ClientConfig, mgr *vfs.MountManager) {
	mgr.OnTOFU = ConfirmTOFUFingerprint
	mgr.OnFPMismatch = AlertFingerprintMismatch
	mgr.OnLockConflict = func(ev protocol.LockConflictNotifyPush) {
		ShowLockConflictBalloon(mgr.CurrentUsername(), ev)
	}

	systray.Run(func() {
		systray.SetIcon(AppIconBytes())
		systray.SetTitle("LanDrive")
		systray.SetTooltip("LanDrive 局域网安全共享网盘客户端")

		mStatus := systray.AddMenuItem("状态: 未挂载", "当前挂载连接状态")
		mStatus.Disable()
		systray.AddSeparator()

		mConfig := systray.AddMenuItem("配置连接...", "配置服务器 IP、共享目录、账号密码与挂载盘符")
		mMount := systray.AddMenuItem("挂载网络盘", "立即连接服务端并挂载虚拟盘符")
		mUnmount := systray.AddMenuItem("卸载网络盘", "安全断开并卸载虚拟盘符")
		mUnmount.Disable()
		mLocks := systray.AddMenuItem("查看/解除文件占用", "查看全部客户端文件占用并强制解锁（仅管理员）")
		mLocks.Hide()
		mInspect := systray.AddMenuItem("查看连接状态", "查看当前 TLS 1.3 指纹、权限级别与挂载详情")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("退出", "安全卸载虚拟盘符并退出 LanDrive")

		StartInspectPipeServer(mgr)

		mgr.OnState = func(statusText string, mounted bool) {
			mStatus.SetTitle("状态: " + statusText)
			systray.SetTooltip("LanDrive - " + statusText)
			if mounted {
				mMount.Disable()
				mUnmount.Enable()
				if mgr.CurrentRole() == "admin" {
					mLocks.Show()
					mLocks.Enable()
				} else {
					mLocks.Hide()
				}
			} else {
				mMount.Enable()
				mUnmount.Disable()
				mLocks.Hide()
			}
		}

		if cfg.AutoMount && cfg.ServerAddr != "" && cfg.ShareName != "" {
			go func() {
				_ = mgr.Mount("")
			}()
		}

		go func() {
			for {
				select {
				case <-mConfig.ClickedCh:
					saved, _ := ShowConfigDialog(cfg)
					if saved {
						mounted, _, _, _, _, _ := mgr.StatusSnapshot()
						if mounted {
							mgr.Unmount()
						}
						if err := mgr.Mount(""); err != nil {
							ShowInfoBox("LanDrive 挂载失败", err.Error(), true)
						}
					}
				case <-mMount.ClickedCh:
					if err := mgr.Mount(""); err != nil {
						ShowInfoBox("LanDrive 挂载失败", err.Error(), true)
					}
				case <-mUnmount.ClickedCh:
					mgr.Unmount()
				case <-mLocks.ClickedCh:
					ShowLocksDialog(mgr, "")
				case <-mInspect.ClickedCh:
					mounted, drv, srv, sh, access, fp := mgr.StatusSnapshot()
					stateStr := "未挂载"
					if mounted {
						stateStr = "已连接并挂载 (TLS 1.3 + yamux)"
					}
					if fp == "" {
						fp = cfg.GetTrustedFingerprint(srv)
					}
					if fp == "" {
						fp = "(尚未绑定)"
					}
					role := mgr.CurrentRole()
					if role == "" {
						role = "-"
					}
					msg := fmt.Sprintf(
						"运行状态：%s\r\n服务器地址：%s\r\n共享名称：%s\r\n本地盘符：%s\r\n登录角色：%s\r\n当前权限：%s\r\n信任证书指纹 (SHA-256)：\r\n%s",
						stateStr, srv, sh, drv, role, access, fp,
					)
					ShowInfoBox("LanDrive 连接状态详情", msg, false)
				case <-mQuit.ClickedCh:
					CleanupBalloonIcon()
					mgr.Unmount()
					systray.Quit()
					return
				}
			}
		}()
	}, func() {
		CleanupBalloonIcon()
		mgr.Unmount()
	})
}
