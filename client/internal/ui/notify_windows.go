//go:build windows

package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon = modShell32.NewProc("Shell_NotifyIconW")
	procLoadIconW       = modUser32.NewProc("LoadIconW")
)

const (
	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifWarning = 0x00000002
)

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
	balloonMu       sync.Mutex
	balloonHwnd     uintptr
	balloonIcon     uintptr
	conflictLogMu   sync.Mutex
	recentConflicts []protocol.LockConflictNotifyPush
)

// RecordConflict stores recent lock conflict pushes so non-admin users can inspect recent holders via right-click.
func RecordConflict(ev protocol.LockConflictNotifyPush) {
	conflictLogMu.Lock()
	defer conflictLogMu.Unlock()
	recentConflicts = append([]protocol.LockConflictNotifyPush{ev}, recentConflicts...)
	if len(recentConflicts) > 32 {
		recentConflicts = recentConflicts[:32]
	}
}

func FindRecentConflict(relPath string) (protocol.LockConflictNotifyPush, bool) {
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(relPath, "/\\"), `\`, "/"))
	conflictLogMu.Lock()
	defer conflictLogMu.Unlock()
	for _, ev := range recentConflicts {
		en := strings.ToLower(strings.ReplaceAll(strings.Trim(ev.RelPath, "/\\"), `\`, "/"))
		if en == norm && time.Since(time.UnixMilli(ev.Timestamp)) < 10*time.Minute {
			return ev, true
		}
	}
	return protocol.LockConflictNotifyPush{}, false
}

// ShowLockConflictBalloon formats CR-01 section 3.2.4 bidirectional conflict notices and pops a native Shell_NotifyIconW balloon.
func ShowLockConflictBalloon(currentUser string, ev protocol.LockConflictNotifyPush) {
	RecordConflict(ev)

	fileName := filepath.Base(ev.RelPath)
	if fileName == "" || fileName == "." || fileName == "/" {
		fileName = ev.RelPath
	}

	var title, body string
	if ev.ConflictType == "NETWORK" && strings.EqualFold(ev.HolderUser, currentUser) && !strings.EqualFold(ev.RequesterUser, currentUser) {
		title = "LanDrive 文件占用通知"
		body = fmt.Sprintf("%s (%s) 正在尝试打开你占用的「%s」", ev.RequesterUser, ev.RequesterHost, fileName)
	} else if ev.ConflictType == "NETWORK" {
		title = "LanDrive 文件已被占用"
		body = fmt.Sprintf("「%s」正被 %s (%s) 占用", fileName, ev.HolderUser, ev.HolderHost)
	} else {
		title = "LanDrive 宿主机占用提醒"
		body = fmt.Sprintf("「%s」正被宿主机本地进程 %s (PID:%d) 占用", fileName, ev.LocalProcessName, ev.LocalPID)
	}

	ShowBalloonNotification(title, body)
}

// ShowBalloonNotification displays a Windows 7/10/11 native Shell_NotifyIconW balloon/toast notification.
func ShowBalloonNotification(title, body string) {
	balloonMu.Lock()
	defer balloonMu.Unlock()

	if balloonHwnd == 0 {
		hInst, _, _ := procGetModuleHandleW.Call(0)
		balloonIcon, _, _ = procLoadIconW.Call(hInst, 1)
		if balloonIcon == 0 {
			balloonIcon, _, _ = procLoadIconW.Call(0, 32515) // IDI_WARNING
		}
		className, _ := windows.UTF16PtrFromString("LanDriveNotifyHiddenWnd")
		wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
			ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
			return ret
		})
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProc,
			hInstance:     hInst,
			lpszClassName: className,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		hwnd, _, _ := procCreateWindowExW.Call(
			0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(className)),
			0, 0, 0, 0, 0, 0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}
		balloonHwnd = hwnd

		var addNid notifyIconDataW
		addNid.cbSize = uint32(unsafe.Sizeof(addNid))
		addNid.hWnd = balloonHwnd
		addNid.uID = 2
		addNid.uFlags = nifIcon | nifTip
		addNid.hIcon = balloonIcon
		copyUTF16(addNid.szTip[:], "LanDrive 通知服务")
		procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&addNid)))
	}

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = balloonHwnd
	nid.uID = 2
	nid.uFlags = nifInfo | nifIcon | nifTip
	nid.hIcon = balloonIcon
	nid.uTimeout = 6000
	nid.dwInfoFlags = niifWarning
	copyUTF16(nid.szTip[:], "LanDrive 通知服务")
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], body)
	procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

// CleanupBalloonIcon removes the transient notification icon on application exit.
func CleanupBalloonIcon() {
	balloonMu.Lock()
	defer balloonMu.Unlock()
	if balloonHwnd != 0 {
		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = balloonHwnd
		nid.uID = 2
		procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		procDestroyWindow.Call(balloonHwnd)
		balloonHwnd = 0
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
