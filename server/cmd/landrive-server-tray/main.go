//go:build windows

package main

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/windows"
	"landrive/server/internal/config"
	"landrive/shared/protocol"
)

//go:embed icon.ico
var embeddedServerIcon []byte

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW  = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW   = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW    = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow     = modUser32.NewProc("DestroyWindow")
	procGetMessageW       = modUser32.NewProc("GetMessageW")
	procTranslateMessage  = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW  = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage       = modUser32.NewProc("PostQuitMessage")
	procLoadIconW             = modUser32.NewProc("LoadIconW")
	procCreateIconFromResEx   = modUser32.NewProc("CreateIconFromResourceEx")
	procGetSystemMetrics      = modUser32.NewProc("GetSystemMetrics")
	procCreatePopupMenu       = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW       = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu    = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu       = modUser32.NewProc("DestroyMenu")
	procGetCursorPos      = modUser32.NewProc("GetCursorPos")
	procSetForegroundWin  = modUser32.NewProc("SetForegroundWindow")
	procPostMessageW      = modUser32.NewProc("PostMessageW")
	procShellNotifyIconW  = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW     = modShell32.NewProc("ShellExecuteW")
	procGetModuleHandleW  = modKernel32.NewProc("GetModuleHandleW")
)

const (
	wmUser        = 0x0400
	wmTrayIcon    = wmUser + 10
	wmBalloonPush = wmUser + 11
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifInfo    = 0x00000001
	niifWarning = 0x00000002

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	tpmBottom   = 0x0020
	tpmRight    = 0x0008

	menuOpenAdmin = 2001
	menuViewLocks = 2002
	menuExit      = 2003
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

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeout         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

var (
	trayHwnd     uintptr
	trayIconH    uintptr
	adminBaseURL = "http://127.0.0.1:8443"
	balloonMu    sync.Mutex
	pendingTitle string
	pendingBody  string
)

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	adminBaseURL = resolveAdminURL()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	// Load crisp embedded multi-resolution server icon first so tray icon always renders sharply at any DPI.
	trayIconH = loadEmbeddedTrayIcon(embeddedServerIcon)
	if trayIconH == 0 {
		trayIconH, _, _ = procLoadIconW.Call(hInst, 1)
	}
	if trayIconH == 0 {
		trayIconH, _, _ = procLoadIconW.Call(0, 32512)
	}

	className, _ := windows.UTF16PtrFromString("LanDriveServerTrayClass")
	wndProc := windows.NewCallback(trayWndProc)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hIcon:         trayIconH,
		lpszClassName: className,
		hIconSm:       trayIconH,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	title, _ := windows.UTF16PtrFromString("LanDrive Server Tray")
	trayHwnd, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if trayHwnd == 0 {
		return
	}

	addTrayIcon()
	go wsLoop()

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func resolveAdminURL() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramData"), "LanDrive Server", "config.yaml"),
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "config.yaml"))
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			if cfg, err := config.Load(p); err == nil && cfg.AdminListen != "" {
				scheme := "http"
				if cfg.AdminTLS {
					scheme = "https"
				}
				return fmt.Sprintf("%s://%s", scheme, cfg.AdminListen)
			}
		}
	}
	return "http://127.0.0.1:8443"
}

func addTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayIcon
	nid.hIcon = trayIconH
	copyUTF16(nid.szTip[:], "LanDrive 服务端伴侣（运行中）")
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func removeTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func showBalloon(title, body string) {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1
	nid.uFlags = nifInfo | nifIcon | nifTip
	nid.hIcon = trayIconH
	nid.uTimeout = 6000
	nid.dwInfoFlags = niifWarning
	copyUTF16(nid.szTip[:], "LanDrive 服务端伴侣（运行中）")
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], body)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmTrayIcon:
		switch lParam & 0xFFFF {
		case wmLButtonDbl:
			openBrowser(adminBaseURL)
		case wmRButtonUp:
			showContextMenu(hwnd)
		}
		return 0
	case wmBalloonPush:
		balloonMu.Lock()
		t, b := pendingTitle, pendingBody
		balloonMu.Unlock()
		showBalloon(t, b)
		return 0
	case wmCommand:
		switch wParam & 0xFFFF {
		case menuOpenAdmin:
			openBrowser(adminBaseURL)
		case menuViewLocks:
			openBrowser(adminBaseURL + "/#handles")
		case menuExit:
			removeTrayIcon()
			procDestroyWindow.Call(hwnd)
		}
		return 0
	case wmDestroy:
		removeTrayIcon()
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func showContextMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendMenu := func(flags uintptr, id uintptr, text string) {
		if text == "" {
			procAppendMenuW.Call(menu, flags, id, 0)
			return
		}
		ptr, _ := windows.UTF16PtrFromString(text)
		procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
	}

	appendMenu(mfString, menuOpenAdmin, "打开 Web 管理后台")
	appendMenu(mfString, menuViewLocks, "查看当前文件占用")
	appendMenu(mfSeparator, 0, "")
	appendMenu(mfString, menuExit, "退出托盘（不影响后台服务）")

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWin.Call(hwnd)
	procTrackPopupMenu.Call(menu, tpmBottom|tpmRight, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
}

func openBrowser(url string) {
	verb, _ := windows.UTF16PtrFromString("open")
	target, _ := windows.UTF16PtrFromString(url)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
}

func wsLoop() {
	wsURL := strings.Replace(adminBaseURL, "http://", "ws://", 1)
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1) + "/ws/notifications"

	backoff := 2 * time.Second
	for {
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			time.Sleep(backoff)
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 2 * time.Second

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				_ = conn.Close()
				break
			}
			var ev protocol.LockConflictNotifyPush
			if json.Unmarshal(raw, &ev) == nil {
				holder := ev.HolderUser + " (" + ev.HolderHost + ")"
				if ev.ConflictType == "LOCAL_HOST" {
					holder = fmt.Sprintf("宿主机 %s (PID:%d)", ev.LocalProcessName, ev.LocalPID)
				}
				balloonMu.Lock()
				pendingTitle = "LanDrive 文件占用冲突"
				pendingBody = fmt.Sprintf("「%s」正被 %s 占用；请求方：%s (%s)",
					filepath.Base(ev.RelPath), holder, ev.RequesterUser, ev.RequesterHost)
				balloonMu.Unlock()
				procPostMessageW.Call(trayHwnd, wmBalloonPush, 0, 0)
			}
		}
	}
}

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		copy(dst[:len(dst)-1], u[:len(dst)-1])
		dst[len(dst)-1] = 0
		return
	}
	copy(dst, u)
}

// loadEmbeddedTrayIcon picks the best-fitting PNG/BMP icon frame from an embedded .ico and creates a native HICON.
func loadEmbeddedTrayIcon(ico []byte) uintptr {
	if len(ico) < 22 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count <= 0 || len(ico) < 6+count*16 {
		return 0
	}
	desired, _, _ := procGetSystemMetrics.Call(49) // SM_CXSMICON (DPI-aware small tray icon width)
	targetSize := int(desired)
	if targetSize <= 0 {
		targetSize = 32
	}

	bestIdx := -1
	bestDiff := 1 << 30
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		size := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
		if imgOff < 0 || size <= 0 || imgOff+size > len(ico) {
			continue
		}
		diff := w - targetSize
		if diff < 0 {
			diff = -diff + 1000 // prefer >= targetSize so downscaling stays crisp
		}
		if diff < bestDiff {
			bestDiff = diff
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return 0
	}
	off := 6 + bestIdx*16
	size := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
	imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
	frame := ico[imgOff : imgOff+size]

	hIcon, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		1, // fIcon = TRUE
		0x00030000,
		uintptr(targetSize),
		uintptr(targetSize),
		0,
	)
	return hIcon
}