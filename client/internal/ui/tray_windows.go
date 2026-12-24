//go:build windows

package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
	"landrive/shared/updater"
)

var (
	procCreatePopupMenuTray    = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuWTray        = modUser32.NewProc("AppendMenuW")
	procSetMenuDefaultItemTray = modUser32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenuTray     = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenuTray        = modUser32.NewProc("DestroyMenu")
	procGetCursorPosTray       = modUser32.NewProc("GetCursorPos")
	procRegisterWindowMsgWTray = modUser32.NewProc("RegisterWindowMessageW")
	procFindWindowWTray        = modUser32.NewProc("FindWindowW")
)

const (
	wmTrayCallback  = 0x0400 + 21
	wmTrayUpdateTip = 0x0400 + 22
	wmTrayQuit      = 0x0400 + 23
	wmTrayActivate  = 0x0400 + 24
	wmTrayBalloon   = 0x0400 + 25
	wmDestroyTray   = 0x0002
	wmCommandTray   = 0x0111
	wmLButtonDblClk = 0x0203
	wmRButtonUpTray = 0x0205

	nifMessageTray = 0x00000001

	mfStringTray    = 0x00000000
	mfGrayedTray    = 0x00000001
	mfDisabledTray  = 0x00000002
	mfSeparatorTray = 0x00000800

	tpmRightAlign  = 0x0008
	tpmBottomAlign = 0x0020

	cmdTrayOpen          = 3001
	cmdTrayStatus        = 3002
	cmdTrayUploadStatus  = 3003
	cmdTrayConnectAll    = 3004
	cmdTrayDisconnectAll = 3005
	cmdTrayOpenBrowser   = 3006
	cmdTrayQuit          = 3007
)

const clientTrayClassName = "LanDriveClientTrayWnd"

// AcquireSingleInstance prevents multiple concurrent LanDrive client instances from colliding over
// client.yaml, system tray icons, and WinFsp drive letters. If an instance is already running, it signals
// the existing tray window to open/foreground the control panel and returns ok=false.
func AcquireSingleInstance() (release func(), ok bool) {
	namePtr, err := windows.UTF16PtrFromString(`Local\LanDriveClientMutex`)
	if err != nil {
		return func() {}, true
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		if clsPtr, cErr := windows.UTF16PtrFromString(clientTrayClassName); cErr == nil {
			existing, _, _ := procFindWindowWTray.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
			if existing != 0 {
				procPostMessageUI.Call(existing, wmTrayActivate, 0, 0)
			}
		}
		return func() {}, false
	}
	if err != nil {
		return func() {}, true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = windows.CloseHandle(h)
		})
	}, true
}

// RunApp starts the local embedded UI server, native Win32 system tray (supporting left double-click to open),
// and native WebView2 (or browser fallback) main window.
func RunApp(cfg *config.ClientConfig, mgr *vfs.DriveManager, startMinimized bool) {
	uploader := upload.NewManager()
	mgr.SetUploadManager(uploader)

	updMode, updSource, updOfflineDir, updInterval := cfg.GetUpdateConfig()
	updBase := os.Getenv("LOCALAPPDATA")
	if updBase == "" {
		updBase = os.TempDir()
	}
	var lastNotifiedUpdateVer string
	var lastNotifiedDownloadedVer string
	var updNotifyMu sync.Mutex

	var console *WebConsole
	upd := updater.NewManager(updater.Options{
		CurrentVersion: updater.CurrentVersion,
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    filepath.Join(updBase, "LanDrive", "Updates"),
		Mode:           updMode,
		Source:         updSource,
		OfflineDir:     updOfflineDir,
		Interval:       updInterval,
		Repo:           updater.DefaultRepo,
		OnLog: func(level, msg string) {
			if level == "WARN" || level == "ERROR" {
				applog.Warn("UPDATE", "", "%s", msg)
			} else {
				applog.Info("UPDATE", "", "%s", msg)
			}
		},
		OnChange: func(st updater.Status) {
			if console != nil {
				console.BroadcastUpdate(st)
			}
			if !st.HasUpdate || st.LatestVersion == "" {
				return
			}
			updNotifyMu.Lock()
			defer updNotifyMu.Unlock()
			if st.State == updater.StateDownloaded && st.Verified && lastNotifiedDownloadedVer != st.LatestVersion {
				lastNotifiedDownloadedVer = st.LatestVersion
				lastNotifiedUpdateVer = st.LatestVersion
				ShowBalloonNotification("LanDrive 新版本已就绪", fmt.Sprintf("v%s 安装包已拷贝/下载并通过 SHA-256 校验，请在「关于」中点击一键安装。", st.LatestVersion))
			} else if st.State == updater.StateAvailable && st.Mode == updater.ModeCheck && lastNotifiedUpdateVer != st.LatestVersion {
				lastNotifiedUpdateVer = st.LatestVersion
				srcLabel := "GitHub"
				if st.Source == updater.SourceOffline {
					srcLabel = "离线更新目录"
				}
				ShowBalloonNotification("发现 LanDrive 新版本", fmt.Sprintf("%s 检测到 v%s（当前 v%s），可打开客户端「关于」获取更新。", srcLabel, st.LatestVersion, st.CurrentVersion))
			}
		},
	})

	var err error
	console, err = NewWebConsole(cfg, mgr, uploader, upd)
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

	var (
		tipMu      sync.Mutex
		currentTip = "LanDrive 多协议网络磁盘客户端"
		trayHwnd   uintptr
		trayIconH  uintptr
		quitOnce   sync.Once
	)

	updateTrayTooltip := func() {
		cnt := mgr.ConnectedCount()
		total := len(cfg.ListDrives())
		activeUp := uploader.ActiveCount()
		tip := fmt.Sprintf("LanDrive - 已连接 %d / %d 个磁盘", cnt, total)
		if activeUp > 0 {
			tip = fmt.Sprintf("%s · 上传中 %d 个", tip, activeUp)
		}
		tipMu.Lock()
		currentTip = tip
		hwnd := trayHwnd
		tipMu.Unlock()
		if hwnd != 0 {
			procPostMessageUI.Call(hwnd, wmTrayUpdateTip, 0, 0)
		}
	}

	mgr.OnChanged = func() {
		console.BroadcastDrives()
		updateTrayTooltip()
	}
	uploader.OnChange = func() {
		console.BroadcastUploads()
		updateTrayTooltip()
	}

	st := vfs.EnsureWinFspEnv()
	applog.Info("SYSTEM", "", "LanDrive v%s 已启动，%s", updater.CurrentVersion, st.DiagnosticMsg)
	// Keep Windows autostart mechanism aligned with current privilege session automatically:
	// when running elevated with auto_start enabled, automatically upgrade HKCU\Run to a silent HighestAvailable logon task.
	if autoStart, _, _, _, _, _, _, _, _ := cfg.GetOptions(); autoStart {
		if syncErr := config.SyncAutoStartRegistry(true); syncErr != nil {
			applog.Warn("SYSTEM", "", "同步开机自启配置失败: %v", syncErr)
		} else {
			applog.Info("SYSTEM", "", "开机自启已就绪（模式=%s）", config.GetAutoStartMode())
		}
	}
	upd.Start()

	// Lock the Win32 tray message loop onto a dedicated OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	trayIconH = loadHIconFromICO(AppIconBytes(), 0)
	if trayIconH == 0 {
		trayIconH, _, _ = procLoadIconW.Call(0, 32512)
	}

	taskbarCreatedMsgPtr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	wmTaskbarCreatedR, _, _ := procRegisterWindowMsgWTray.Call(uintptr(unsafe.Pointer(taskbarCreatedMsgPtr)))
	wmTaskbarCreated := uint32(wmTaskbarCreatedR)

	addOrUpdateIcon := func(hwnd uintptr, action uintptr) {
		tipMu.Lock()
		tip := currentTip
		tipMu.Unlock()

		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = hwnd
		nid.uID = 1
		nid.uFlags = nifMessageTray | nifIcon | nifTip
		nid.uCallbackMessage = wmTrayCallback
		nid.hIcon = trayIconH
		copyUTF16(nid.szTip[:], tip)
		procShellNotifyIcon.Call(action, uintptr(unsafe.Pointer(&nid)))
	}

	removeIcon := func(hwnd uintptr) {
		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = hwnd
		nid.uID = 1
		procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}

	showContextMenu := func(hwnd uintptr) {
		menu, _, _ := procCreatePopupMenuTray.Call()
		if menu == 0 {
			return
		}
		defer procDestroyMenuTray.Call(menu)

		appendItem := func(flags uintptr, id uintptr, text string) {
			if text == "" {
				procAppendMenuWTray.Call(menu, flags, id, 0)
				return
			}
			ptr, _ := windows.UTF16PtrFromString(text)
			procAppendMenuWTray.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
		}

		cnt := mgr.ConnectedCount()
		total := len(cfg.ListDrives())
		activeUp := uploader.ActiveCount()

		appendItem(mfStringTray, cmdTrayOpen, "打开主界面")
		procSetMenuDefaultItemTray.Call(menu, cmdTrayOpen, 0)
		appendItem(mfStringTray|mfGrayedTray|mfDisabledTray, cmdTrayStatus, fmt.Sprintf("已连接 %d / %d 个磁盘", cnt, total))
		if activeUp > 0 {
			appendItem(mfStringTray|mfGrayedTray|mfDisabledTray, cmdTrayUploadStatus, fmt.Sprintf("正在后台上传 %d 个文件", activeUp))
		}
		appendItem(mfSeparatorTray, 0, "")
		appendItem(mfStringTray, cmdTrayConnectAll, "连接全部磁盘")
		appendItem(mfStringTray, cmdTrayDisconnectAll, "断开全部磁盘")
		appendItem(mfSeparatorTray, 0, "")
		appendItem(mfStringTray, cmdTrayOpenBrowser, "在浏览器中打开控制台")
		appendItem(mfStringTray, cmdTrayQuit, "退出 LanDrive")

		var pt point
		procGetCursorPosTray.Call(uintptr(unsafe.Pointer(&pt)))
		procSetForegroundWinUI.Call(hwnd)
		procTrackPopupMenuTray.Call(menu, tpmBottomAlign|tpmRightAlign, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
		procPostMessageUI.Call(hwnd, 0, 0, 0)
	}

	shutdownAll := func(hwnd uintptr) {
		quitOnce.Do(func() {
			upd.Stop()
			CleanupBalloonIcon()
			CleanupWindowIcons()
			mgr.Close()
			console.Close()
			procPostMessageUI.Call(hwnd, wmTrayQuit, 0, 0)
		})
	}

	console.SetExitHandler(func() {
		tipMu.Lock()
		h := trayHwnd
		tipMu.Unlock()
		if h != 0 {
			go shutdownAll(h)
		}
	})

	win.OnClosed = func() {
		_, minTray, _, _, _, _, _, _, _ := cfg.GetOptions()
		if !minTray {
			tipMu.Lock()
			h := trayHwnd
			tipMu.Unlock()
			if h != 0 {
				go shutdownAll(h)
			}
		}
	}

	className, _ := windows.UTF16PtrFromString(clientTrayClassName)
	wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
		if wmTaskbarCreated != 0 && msg == wmTaskbarCreated {
			addOrUpdateIcon(hwnd, nimAdd)
			return 0
		}
		switch msg {
		case wmTrayCallback:
			switch lParam & 0xFFFF {
			case wmLButtonDblClk:
				// Double-click taskbar tray icon opens / restores the LanDrive client window immediately.
				win.Show()
			case wmRButtonUpTray:
				showContextMenu(hwnd)
			}
			return 0
		case wmTrayActivate:
			win.Show()
			return 0
		case wmTrayBalloon:
			for _, item := range drainBalloonQueue() {
				var nid notifyIconDataW
				nid.cbSize = uint32(unsafe.Sizeof(nid))
				nid.hWnd = hwnd
				nid.uID = 1
				nid.uFlags = nifInfo | nifIcon
				nid.hIcon = trayIconH
				nid.uTimeout = 6000
				nid.dwInfoFlags = niifWarning
				copyUTF16(nid.szInfoTitle[:], item.title)
				copyUTF16(nid.szInfo[:], item.body)
				procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
			}
			return 0
		case wmTrayUpdateTip:
			addOrUpdateIcon(hwnd, nimModify)
			return 0
		case wmTrayQuit:
			removeIcon(hwnd)
			procDestroyWindow.Call(hwnd)
			return 0
		case wmCommandTray:
			switch wParam & 0xFFFF {
			case cmdTrayOpen:
				win.Show()
			case cmdTrayConnectAll:
				go mgr.ConnectAll()
			case cmdTrayDisconnectAll:
				go mgr.DisconnectAll()
			case cmdTrayOpenBrowser:
				OpenShellTarget(console.URL())
			case cmdTrayQuit:
				go shutdownAll(hwnd)
			}
			return 0
		case wmDestroyTray:
			removeIcon(hwnd)
			procPostQuitMessageUI.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hIcon:         trayIconH,
		lpszClassName: className,
		hIconSm:       trayIconH,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	title, _ := windows.UTF16PtrFromString("LanDrive")
	hwnd, _, _ := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		ShowInfoBox("LanDrive 启动失败", "无法创建系统托盘窗口", true)
		return
	}

	tipMu.Lock()
	trayHwnd = hwnd
	tipMu.Unlock()

	registerPrimaryTrayForBalloon(hwnd, wmTrayBalloon)
	addOrUpdateIcon(hwnd, nimAdd)
	updateTrayTooltip()

	// Auto-mount configured drives on startup.
	mgr.ConnectAutoMounts()

	if !startMinimized {
		win.Show()
	}

	var m msgStruct
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	unregisterPrimaryTrayForBalloon()
	if trayIconH != 0 {
		procDestroyIconUI.Call(trayIconH)
	}
}
