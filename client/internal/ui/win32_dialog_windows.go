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
	bsAutoCheckBox  = 0x0003
	bsDefPushButton = 0x0001

	wmDestroy = 0x0002
	wmClose   = 0x0010
	wmCommand = 0x0111
	wmSetFont = 0x0030

	cbAddString = 0x0143
	cbSetCurSel = 0x014E
	cbGetCurSel = 0x0147
	bmGetCheck  = 0x00F0
	bmSetCheck  = 0x00F1
	bstChecked  = 1

	swShow         = 5
	idcArrow       = 32512
	colorBtnFace   = 15
	defaultGuiFont = 17

	ctrlSaveBtn   = 1001
	ctrlCancelBtn = 1002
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

// ShowConfigDialog opens a pure native Win32 configuration dialog (zero WebView2/Electron dependency, works on Win7 SP1/10/11).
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
			260, 200, 430, 345,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		font, _, _ := procGetStockObject.Call(defaultGuiFont)
		mkCtrl := func(cls, txt string, style uint32, x, y, w, h int, id uintptr) uintptr {
			cPtr, _ := windows.UTF16PtrFromString(cls)
			tPtr, _ := windows.UTF16PtrFromString(txt)
			ch, _, _ := procCreateWindowExW.Call(
				0,
				uintptr(unsafe.Pointer(cPtr)),
				uintptr(unsafe.Pointer(tPtr)),
				uintptr(wsChild|wsVisible|style),
				uintptr(x), uintptr(y), uintptr(w), uintptr(h),
				hwnd, id, hInst, 0,
			)
			if ch != 0 && font != 0 {
				procSendMessageW.Call(ch, wmSetFont, font, 1)
			}
			return ch
		}

		mkCtrl("STATIC", "服务器 IP 与端口:", 0, 22, 22, 120, 22, 0)
		st.editServer = mkCtrl("EDIT", cfg.ServerAddr, wsBorder|wsTabStop|esAutoHScroll, 150, 19, 240, 24, 101)

		mkCtrl("STATIC", "共享目录名称:", 0, 22, 58, 120, 22, 0)
		st.editShare = mkCtrl("EDIT", cfg.ShareName, wsBorder|wsTabStop|esAutoHScroll, 150, 55, 240, 24, 102)

		mkCtrl("STATIC", "登录用户名:", 0, 22, 94, 120, 22, 0)
		st.editUser = mkCtrl("EDIT", cfg.Username, wsBorder|wsTabStop|esAutoHScroll, 150, 91, 240, 24, 103)

		mkCtrl("STATIC", "登录密码 (DPAPI):", 0, 22, 130, 120, 22, 0)
		st.editPass = mkCtrl("EDIT", cfg.GetPassword(), wsBorder|wsTabStop|esAutoHScroll|esPassword, 150, 127, 240, 24, 104)

		mkCtrl("STATIC", "本地挂载盘符:", 0, 22, 166, 120, 22, 0)
		st.comboDrive = mkCtrl("COMBOBOX", "", wsTabStop|cbsDropDownList|wsVScroll, 150, 163, 100, 220, 105)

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

		st.chkAutoMount = mkCtrl("BUTTON", "启动客户端时自动挂载网络盘", wsTabStop|bsAutoCheckBox, 150, 200, 240, 22, 106)
		if cfg.AutoMount {
			procSendMessageW.Call(st.chkAutoMount, bmSetCheck, bstChecked, 0)
		}

		st.chkAutoStart = mkCtrl("BUTTON", "Windows 开机自动启动客户端", wsTabStop|bsAutoCheckBox, 150, 228, 240, 22, 107)
		if cfg.AutoStart {
			procSendMessageW.Call(st.chkAutoStart, bmSetCheck, bstChecked, 0)
		}

		mkCtrl("BUTTON", "保存配置", wsTabStop|bsDefPushButton, 188, 266, 96, 30, ctrlSaveBtn)
		mkCtrl("BUTTON", "取消", wsTabStop, 294, 266, 96, 30, ctrlCancelBtn)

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

func getWinText(hwnd uintptr) string {
	length, _, _ := procGetWindowTextLenW.Call(hwnd)
	buf := make([]uint16, length+2)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), length+1)
	return windows.UTF16ToString(buf)
}
