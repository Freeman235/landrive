//go:build windows

package ui

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/client/internal/config"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procMessageBoxW       = modUser32.NewProc("MessageBoxW")
	procRegisterClassExW  = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW   = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW    = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow     = modUser32.NewProc("DestroyWindow")
	procShowWindow        = modUser32.NewProc("ShowWindow")
	procUpdateWindow      = modUser32.NewProc("UpdateWindow")
	procGetMessageW       = modUser32.NewProc("GetMessageW")
	procTranslateMessage  = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW  = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage   = modUser32.NewProc("PostQuitMessage")
	procSendMessageW      = modUser32.NewProc("SendMessageW")
	procGetWindowTextW    = modUser32.NewProc("GetWindowTextW")
	procGetWindowTextLenW = modUser32.NewProc("GetWindowTextLengthW")
	procSetForegroundWin  = modUser32.NewProc("SetForegroundWindow")
	procLoadCursorW       = modUser32.NewProc("LoadCursorW")
	procGetDC             = modUser32.NewProc("GetDC")
	procReleaseDC         = modUser32.NewProc("ReleaseDC")
	procEnableWindow      = modUser32.NewProc("EnableWindow")
	procGetDeviceCaps     = modGdi32.NewProc("GetDeviceCaps")
	procCreateFontW       = modGdi32.NewProc("CreateFontW")
	procDeleteObject      = modGdi32.NewProc("DeleteObject")
	procGetStockObject    = modGdi32.NewProc("GetStockObject")
	procGetModuleHandleW  = modKernel32.NewProc("GetModuleHandleW")
)

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconInformation = 0x00000040
	mbIconWarning     = 0x00000030
	mbIconError       = 0x00000010
	mbTopMost         = 0x00040000
	idYes             = 6

	wsOverlapped    = 0x00000000
	wsCaption       = 0x00C00000
	wsSysMenu       = 0x00080000
	wsVisible       = 0x10000000
	wsChild         = 0x40000000
	wsTabStop       = 0x00010000
	wsBorder        = 0x00800000
	esAutoHScroll   = 0x0080
	esPassword      = 0x0020
	cbsDropDownList = 0x0003
	wsVScroll       = 0x00200000
	wsHScroll       = 0x00100000
	bsAutoCheckBox  = 0x0003
	bsDefPushButton = 0x0001
	lbsNotify       = 0x0001
	lbsNoIntegral   = 0x0100

	wmDestroy = 0x0002
	wmClose   = 0x0010
	wmCommand = 0x0111
	wmSetFont = 0x0030

	cbAddString    = 0x0143
	cbSetCurSel    = 0x014E
	cbGetCurSel    = 0x0147
	lbAddString    = 0x0180
	lbResetContent = 0x0184
	lbGetCurSel    = 0x0188
	bmGetCheck     = 0x00F0
	bmSetCheck     = 0x00F1
	bstChecked     = 1

	swShow           = 5
	idcArrow         = 32512
	colorBtnFace     = 15
	defaultGuiFont   = 17
	logPixelsX       = 88
	defaultCharset   = 1
	cleartypeQuality = 5

	ctrlSaveBtn   = 1001
	ctrlCancelBtn = 1002

	ctrlLockRefreshBtn = 2001
	ctrlLockUnlockBtn  = 2002
	ctrlLockCloseBtn   = 2003
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x, y int32
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

func getSystemDPI() int {
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return 96
	}
	dpi, _, _ := procGetDeviceCaps.Call(hdc, logPixelsX)
	procReleaseDC.Call(0, hdc)
	if dpi < 96 {
		return 96
	}
	return int(dpi)
}

func scalePx(px, dpi int) int {
	return (px*dpi + 48) / 96
}

func createDPIScaledFont(dpi int) (uintptr, bool) {
	height := -((9*dpi + 36) / 72)
	face, _ := windows.UTF16PtrFromString("Microsoft YaHei UI")
	hFont, _, _ := procCreateFontW.Call(
		uintptr(int32(height)),
		0, 0, 0,
		400, // FW_NORMAL
		0, 0, 0,
		defaultCharset,
		0, 0,
		cleartypeQuality,
		0,
		uintptr(unsafe.Pointer(face)),
	)
	if hFont != 0 {
		return hFont, true
	}
	fallback, _, _ := procGetStockObject.Call(defaultGuiFont)
	return fallback, false
}

// ConfirmTOFUFingerprint displays a native Win32 confirmation dialog for first-time certificate pinning (Win7/10/11 compatible).
func ConfirmTOFUFingerprint(serverAddr, prettyFP, _ string) bool {
	title, _ := windows.UTF16PtrFromString("LanDrive 首次连接安全证书校验 (TOFU)")
	body := fmt.Sprintf(
		"首次连接服务器：%s\r\n\r\n服务端 100 年自签 TLS 证书 SHA-256 指纹：\r\n%s\r\n\r\n请与宿主机 Web 管理后台首页显示的指纹核对一致。\r\n点击「是(Y)」信任并永久绑定该服务器公钥指纹；点击「否(N)」取消连接。",
		serverAddr, prettyFP,
	)
	bodyPtr, _ := windows.UTF16PtrFromString(body)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bodyPtr)), uintptr(unsafe.Pointer(title)), mbYesNo|mbIconWarning|mbTopMost)
	return ret == idYes
}

// AlertFingerprintMismatch warns the user of a potential LAN MITM attack when a pinned server fingerprint changes.
func AlertFingerprintMismatch(serverAddr, expectedFP, actualFP string) {
	title, _ := windows.UTF16PtrFromString("LanDrive 安全告警：证书指纹不匹配！")
	body := fmt.Sprintf(
		"服务器 %s 的证书指纹与本地已信任指纹不一致，连接已被立即阻断（防范局域网中间人劫持）！\r\n\r\n本地信任指纹：\r\n%s\r\n\r\n当前服务端指纹：\r\n%s\r\n\r\n若宿主机确实重新生成过证书，请在客户端配置文件中清除旧指纹后重连。",
		serverAddr, expectedFP, actualFP,
	)
	bodyPtr, _ := windows.UTF16PtrFromString(body)
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bodyPtr)), uintptr(unsafe.Pointer(title)), mbOK|mbIconError|mbTopMost)
}

// ShowInfoBox displays a native Win32 informational dialog.
func ShowInfoBox(titleStr, bodyStr string, isErr bool) {
	title, _ := windows.UTF16PtrFromString(titleStr)
	body, _ := windows.UTF16PtrFromString(bodyStr)
	flags := uintptr(mbOK | mbIconInformation | mbTopMost)
	if isErr {
		flags = uintptr(mbOK | mbIconError | mbTopMost)
	}
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), flags)
}

func confirmYesNo(titleStr, bodyStr string) bool {
	title, _ := windows.UTF16PtrFromString(titleStr)
	body, _ := windows.UTF16PtrFromString(bodyStr)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), mbYesNo|mbIconWarning|mbTopMost)
	return ret == idYes
}

type dialogState struct {
	editServer   uintptr
	editShare    uintptr
	editUser     uintptr
	editPass     uintptr
	comboDrive   uintptr
	chkAutoMount uintptr
	chkAutoStart uintptr
	drives       []string
	saved        bool
	outServer    string
	outShare     string
	outUser      string
	outPass      string
	outDrive     string
	outAutoMount bool
	outAutoStart bool
}

var (
	dlgMu      sync.Mutex
	activeDlg  *dialogState
	classOnce  sync.Once
	wndProcPtr uintptr
)

// ShowConfigDialog opens a DPI-aware pure native Win32 configuration dialog (Win7 SP1/10/11 compatible).
func ShowConfigDialog(cfg *config.ClientConfig) (saved bool, err error) {
	dlgMu.Lock()
	if activeDlg != nil {
		dlgMu.Unlock()
		return false, nil
	}

	doneCh := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		dpi := getSystemDPI()
		s := func(px int) int { return scalePx(px, dpi) }

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := windows.UTF16PtrFromString("LanDriveConfigWndClass")

		st := &dialogState{}
		for ch := byte('D'); ch <= byte('Z'); ch++ {
			st.drives = append(st.drives, string(ch)+":")
		}
		activeDlg = st
		dlgMu.Unlock()

		defer func() {
			dlgMu.Lock()
			res := st.saved
			activeDlg = nil
			dlgMu.Unlock()
			doneCh <- res
		}()

		classOnce.Do(func() {
			wndProcPtr = windows.NewCallback(configWndProc)
			cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
			wc := wndClassExW{
				cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
				lpfnWndProc:   wndProcPtr,
				hInstance:     hInst,
				hCursor:       cursor,
				hbrBackground: colorBtnFace + 1,
				lpszClassName: className,
			}
			procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		})

		title, _ := windows.UTF16PtrFromString("LanDrive 客户端连接配置")
		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(title)),
			wsOverlapped|wsCaption|wsSysMenu|wsVisible,
			uintptr(s(220)), uintptr(s(160)), uintptr(s(450)), uintptr(s(360)),
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		font, ownFont := createDPIScaledFont(dpi)
		mkCtrl := func(cls, txt string, style uint32, x, y, w, h int, id uintptr) uintptr {
			cPtr, _ := windows.UTF16PtrFromString(cls)
			tPtr, _ := windows.UTF16PtrFromString(txt)
			ch, _, _ := procCreateWindowExW.Call(
				0,
				uintptr(unsafe.Pointer(cPtr)),
				uintptr(unsafe.Pointer(tPtr)),
				uintptr(wsChild|wsVisible|style),
				uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(h)),
				hwnd, id, hInst, 0,
			)
			if ch != 0 && font != 0 {
				procSendMessageW.Call(ch, wmSetFont, font, 1)
			}
			return ch
		}

		mkCtrl("STATIC", "服务器 IP 与端口:", 0, 22, 24, 130, 22, 0)
		st.editServer = mkCtrl("EDIT", cfg.ServerAddr, wsBorder|wsTabStop|esAutoHScroll, 158, 20, 252, 26, 101)

		mkCtrl("STATIC", "共享目录名称:", 0, 22, 62, 130, 22, 0)
		st.editShare = mkCtrl("EDIT", cfg.ShareName, wsBorder|wsTabStop|esAutoHScroll, 158, 58, 252, 26, 102)

		mkCtrl("STATIC", "登录用户名:", 0, 22, 100, 130, 22, 0)
		st.editUser = mkCtrl("EDIT", cfg.Username, wsBorder|wsTabStop|esAutoHScroll, 158, 96, 252, 26, 103)

		mkCtrl("STATIC", "登录密码 (DPAPI):", 0, 22, 138, 130, 22, 0)
		st.editPass = mkCtrl("EDIT", cfg.GetPassword(), wsBorder|wsTabStop|esAutoHScroll|esPassword, 158, 134, 252, 26, 104)

		mkCtrl("STATIC", "本地挂载盘符:", 0, 22, 176, 130, 22, 0)
		st.comboDrive = mkCtrl("COMBOBOX", "", wsTabStop|cbsDropDownList|wsVScroll, 158, 172, 110, 240, 105)

		curDrive := config.NormalizeDriveLetter(cfg.DriveLetter)
		selIdx := len(st.drives) - 1
		for idx, drv := range st.drives {
			p, _ := windows.UTF16PtrFromString(drv)
			procSendMessageW.Call(st.comboDrive, cbAddString, 0, uintptr(unsafe.Pointer(p)))
			if drv == curDrive {
				selIdx = idx
			}
		}
		procSendMessageW.Call(st.comboDrive, cbSetCurSel, uintptr(selIdx), 0)

		st.chkAutoMount = mkCtrl("BUTTON", "启动客户端时自动挂载网络盘", wsTabStop|bsAutoCheckBox, 158, 212, 252, 24, 106)
		if cfg.AutoMount {
			procSendMessageW.Call(st.chkAutoMount, bmSetCheck, bstChecked, 0)
		}

		st.chkAutoStart = mkCtrl("BUTTON", "Windows 开机自动启动客户端", wsTabStop|bsAutoCheckBox, 158, 242, 252, 24, 107)
		if cfg.AutoStart {
			procSendMessageW.Call(st.chkAutoStart, bmSetCheck, bstChecked, 0)
		}

		mkCtrl("BUTTON", "保存配置", wsTabStop|bsDefPushButton, 200, 282, 100, 32, ctrlSaveBtn)
		mkCtrl("BUTTON", "取消", wsTabStop, 310, 282, 100, 32, ctrlCancelBtn)

		procShowWindow.Call(hwnd, swShow)
		procUpdateWindow.Call(hwnd)
		procSetForegroundWin.Call(hwnd)

		var msg winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}

		if ownFont && font != 0 {
			procDeleteObject.Call(font)
		}

		if st.saved {
			cfg.ServerAddr = strings.TrimSpace(st.outServer)
			cfg.ShareName = strings.TrimSpace(st.outShare)
			cfg.Username = strings.TrimSpace(st.outUser)
			cfg.DriveLetter = config.NormalizeDriveLetter(st.outDrive)
			cfg.AutoMount = st.outAutoMount
			cfg.AutoStart = st.outAutoStart
			_ = cfg.SetPassword(st.outPass)
			_ = cfg.Save()
			_ = config.SyncAutoStartRegistry(cfg.AutoStart)
		}
	}()

	res := <-doneCh
	return res, nil
}

func configWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCommand:
		id := wParam & 0xFFFF
		if id == ctrlSaveBtn {
			dlgMu.Lock()
			st := activeDlg
			dlgMu.Unlock()
			if st != nil {
				st.outServer = getWinText(st.editServer)
				st.outShare = getWinText(st.editShare)
				st.outUser = getWinText(st.editUser)
				st.outPass = getWinText(st.editPass)
				sel, _, _ := procSendMessageW.Call(st.comboDrive, cbGetCurSel, 0, 0)
				if int(sel) >= 0 && int(sel) < len(st.drives) {
					st.outDrive = st.drives[int(sel)]
				} else {
					st.outDrive = "Z:"
				}
				c1, _, _ := procSendMessageW.Call(st.chkAutoMount, bmGetCheck, 0, 0)
				c2, _, _ := procSendMessageW.Call(st.chkAutoStart, bmGetCheck, 0, 0)
				st.outAutoMount = (c1 == bstChecked)
				st.outAutoStart = (c2 == bstChecked)
				st.saved = true
			}
			procDestroyWindow.Call(hwnd)
			return 0
		}
		if id == ctrlCancelBtn {
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

// HandleInspectLockPath handles Explorer right-click "--inspect-lock <path>" (CR-01 section 4.2.2).
func HandleInspectLockPath(mgr *vfs.MountManager, targetPath string) {
	relPath, ok := mgr.ResolveRelPath(targetPath)
	if !ok {
		ShowInfoBox("LanDrive 文件占用查看", "该文件不属于当前 LanDrive 挂载盘符。", false)
		return
	}

	if mgr.CurrentRole() == "admin" {
		ShowLocksDialog(mgr, relPath)
		return
	}

	if ev, found := FindRecentConflict(relPath); found {
		var detail string
		if ev.ConflictType == "NETWORK" {
			detail = fmt.Sprintf("文件路径：%s\r\n占用方式：局域网客户端占用\r\n占用账号：%s\r\n占用设备：%s (%s)\r\n句柄 ID：#%d",
				ev.RelPath, ev.HolderUser, ev.HolderHost, ev.HolderIP, ev.HandleID)
		} else {
			detail = fmt.Sprintf("文件路径：%s\r\n占用方式：宿主机本地进程占用\r\n进程名称：%s\r\n进程 PID：%d",
				ev.RelPath, ev.LocalProcessName, ev.LocalPID)
		}
		ShowInfoBox("LanDrive 文件占用详情", detail, false)
		return
	}

	ShowInfoBox("LanDrive 文件占用查看",
		fmt.Sprintf("文件：%s\r\n\r\n当前账号为普通用户，仅管理员账号可在客户端执行全量句柄查询与强制解除占用。", relPath), false)
}

type locksDlgState struct {
	mgr        *vfs.MountManager
	filterPath string
	listbox    uintptr
	unlockBtn  uintptr
	handles    []protocol.LockHandleInfo
}

var (
	locksDlgMu       sync.Mutex
	activeLocksDlg   *locksDlgState
	locksClassOnce   sync.Once
	locksWndProcPtr  uintptr
)

// ShowLocksDialog opens a DPI-aware Win32 lock monitor & admin force-unlock dialog (CR-01 section 4.2.1).
func ShowLocksDialog(mgr *vfs.MountManager, filterRelPath string) {
	if mgr.CurrentRole() != "admin" {
		ShowInfoBox("LanDrive 权限不足", "只有管理员账号 (admin) 才能查看并强制解除占用。", true)
		return
	}

	locksDlgMu.Lock()
	if activeLocksDlg != nil {
		locksDlgMu.Unlock()
		return
	}

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		dpi := getSystemDPI()
		s := func(px int) int { return scalePx(px, dpi) }

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := windows.UTF16PtrFromString("LanDriveLocksWndClass")

		st := &locksDlgState{
			mgr:        mgr,
			filterPath: filterRelPath,
		}
		activeLocksDlg = st
		locksDlgMu.Unlock()

		defer func() {
			locksDlgMu.Lock()
			activeLocksDlg = nil
			locksDlgMu.Unlock()
		}()

		locksClassOnce.Do(func() {
			locksWndProcPtr = windows.NewCallback(locksWndProc)
			cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
			wc := wndClassExW{
				cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
				lpfnWndProc:   locksWndProcPtr,
				hInstance:     hInst,
				hCursor:       cursor,
				hbrBackground: colorBtnFace + 1,
				lpszClassName: className,
			}
			procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		})

		title, _ := windows.UTF16PtrFromString("LanDrive 文件占用管理与强制解锁（管理员）")
		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(title)),
			wsOverlapped|wsCaption|wsSysMenu|wsVisible,
			uintptr(s(180)), uintptr(s(140)), uintptr(s(760)), uintptr(s(440)),
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		font, ownFont := createDPIScaledFont(dpi)
		mkCtrl := func(cls, txt string, style uint32, x, y, w, h int, id uintptr) uintptr {
			cPtr, _ := windows.UTF16PtrFromString(cls)
			tPtr, _ := windows.UTF16PtrFromString(txt)
			ch, _, _ := procCreateWindowExW.Call(
				0,
				uintptr(unsafe.Pointer(cPtr)),
				uintptr(unsafe.Pointer(tPtr)),
				uintptr(wsChild|wsVisible|style),
				uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(h)),
				hwnd, id, hInst, 0,
			)
			if ch != 0 && font != 0 {
				procSendMessageW.Call(ch, wmSetFont, font, 1)
			}
			return ch
		}

		headerText := "当前所有共享目录网络占用句柄（选中条目后点击「强制解除占用」）："
		if filterRelPath != "" {
			headerText = fmt.Sprintf("目标路径占用情况：%s", filterRelPath)
		}
		mkCtrl("STATIC", headerText, 0, 18, 16, 700, 22, 0)

		st.listbox = mkCtrl("LISTBOX", "", wsBorder|wsTabStop|wsVScroll|wsHScroll|lbsNotify|lbsNoIntegral, 18, 44, 710, 295, 2000)

		mkCtrl("BUTTON", "刷新列表", wsTabStop, 18, 354, 110, 32, ctrlLockRefreshBtn)
		st.unlockBtn = mkCtrl("BUTTON", "强制解除占用", wsTabStop|bsDefPushButton, 140, 354, 130, 32, ctrlLockUnlockBtn)
		mkCtrl("BUTTON", "关闭", wsTabStop, 618, 354, 110, 32, ctrlLockCloseBtn)

		refreshLocksList(st)

		procShowWindow.Call(hwnd, swShow)
		procUpdateWindow.Call(hwnd)
		procSetForegroundWin.Call(hwnd)

		var msg winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}

		if ownFont && font != 0 {
			procDeleteObject.Call(font)
		}
	}()
}

func refreshLocksList(st *locksDlgState) {
	procSendMessageW.Call(st.listbox, lbResetContent, 0, 0)
	resp, err := st.mgr.ListLocks(st.filterPath)
	if err != nil {
		p, _ := windows.UTF16PtrFromString("查询失败: " + err.Error())
		procSendMessageW.Call(st.listbox, lbAddString, 0, uintptr(unsafe.Pointer(p)))
		st.handles = nil
		procEnableWindow.Call(st.unlockBtn, 0)
		return
	}
	if resp.Code != protocol.ErrOK {
		p, _ := windows.UTF16PtrFromString("服务端拒绝请求: " + resp.Message)
		procSendMessageW.Call(st.listbox, lbAddString, 0, uintptr(unsafe.Pointer(p)))
		st.handles = nil
		procEnableWindow.Call(st.unlockBtn, 0)
		return
	}

	st.handles = resp.Handles
	if len(resp.Handles) == 0 && len(resp.HostLocks) == 0 {
		p, _ := windows.UTF16PtrFromString("（当前没有活跃的网络文件句柄或宿主机本地占用）")
		procSendMessageW.Call(st.listbox, lbAddString, 0, uintptr(unsafe.Pointer(p)))
		procEnableWindow.Call(st.unlockBtn, 0)
		return
	}

	for _, h := range resp.Handles {
		line := fmt.Sprintf("[句柄 #%d] %s:%s | 账号:%s | 设备:%s (%s) | 模式:%s | %ds",
			h.HandleID, h.ShareName, h.RelPath, h.Username, h.ClientHostname, h.ClientIP, h.AccessMode, h.DurationSec)
		p, _ := windows.UTF16PtrFromString(line)
		procSendMessageW.Call(st.listbox, lbAddString, 0, uintptr(unsafe.Pointer(p)))
	}
	for _, hl := range resp.HostLocks {
		line := fmt.Sprintf("[宿主机本地进程 PID:%d] %s (%s) — 只读排查，请在宿主机手动关闭",
			hl.PID, hl.AppName, hl.AppType)
		p, _ := windows.UTF16PtrFromString(line)
		procSendMessageW.Call(st.listbox, lbAddString, 0, uintptr(unsafe.Pointer(p)))
	}

	if len(st.handles) > 0 {
		procEnableWindow.Call(st.unlockBtn, 1)
	} else {
		procEnableWindow.Call(st.unlockBtn, 0)
	}
}

func locksWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCommand:
		id := wParam & 0xFFFF
		locksDlgMu.Lock()
		st := activeLocksDlg
		locksDlgMu.Unlock()

		switch id {
		case ctrlLockRefreshBtn:
			if st != nil {
				refreshLocksList(st)
			}
			return 0
		case ctrlLockUnlockBtn:
			if st != nil {
				sel, _, _ := procSendMessageW.Call(st.listbox, lbGetCurSel, 0, 0)
				idx := int(int32(sel))
				if idx < 0 || idx >= len(st.handles) {
					ShowInfoBox("LanDrive 提示", "请先选中一条网络句柄占用记录（宿主机本地进程不可从此处强杀）。", false)
					return 0
				}
				target := st.handles[idx]
				confirmMsg := fmt.Sprintf(
					"确认强制解除句柄 #%d？\r\n\r\n文件：%s:%s\r\n占用人：%s (%s)\r\n\r\n警告：强制解除可能导致对方未保存内容丢失！",
					target.HandleID, target.ShareName, target.RelPath, target.Username, target.ClientHostname,
				)
				if confirmYesNo("LanDrive 强制解除占用确认", confirmMsg) {
					resp, err := st.mgr.ForceUnlock(target.HandleID)
					if err != nil {
						ShowInfoBox("强制解除失败", err.Error(), true)
					} else if resp.Code != protocol.ErrOK {
						ShowInfoBox("强制解除失败", resp.Message, true)
					} else {
						ShowInfoBox("LanDrive 提示", fmt.Sprintf("已强制解除占用：%s", resp.RelPath), false)
					}
					refreshLocksList(st)
				}
			}
			return 0
		case ctrlLockCloseBtn:
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func getWinText(hwnd uintptr) string {
	length, _, _ := procGetWindowTextLenW.Call(hwnd)
	buf := make([]uint16, length+2)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), length+1)
	return windows.UTF16ToString(buf)
}
