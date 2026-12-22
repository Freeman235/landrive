//go:build windows

package ui

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

var (
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon     = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW       = modShell32.NewProc("ShellExecuteW")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procCreateIconFromResEx = modUser32.NewProc("CreateIconFromResourceEx")
	procGetSystemMetricsUI  = modUser32.NewProc("GetSystemMetrics")
	procPostMessageUI       = modUser32.NewProc("PostMessageW")
	procPostQuitMessageUI   = modUser32.NewProc("PostQuitMessage")
)

const (
	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifIcon  = 0x00000002
	nifTip   = 0x00000004
	nifState = 0x00000008
	nifInfo  = 0x00000010

	nisHidden = 0x00000001

	niifWarning = 0x00000002

	wmNotifyBalloon = 0x0400 + 88
	wmNotifyQuit    = 0x0400 + 89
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

type balloonPayload struct {
	title string
	body  string
}

var (
	notifyInitOnce  sync.Once
	notifyHwnd      atomic.Uintptr
	notifyIconH     uintptr
	primaryTrayHwnd atomic.Uintptr
	primaryTrayMsg  uint32
	notifyQueueMu   sync.Mutex
	notifyQueue     []balloonPayload
	conflictLogMu   sync.Mutex
	recentConflicts []protocol.LockConflictNotifyPush
)

// registerPrimaryTrayForBalloon routes balloon notifications through the primary tray icon
// so conflict alerts never spawn a duplicate second tray icon.
func registerPrimaryTrayForBalloon(hwnd uintptr, msg uint32) {
	primaryTrayMsg = msg
	primaryTrayHwnd.Store(hwnd)
}

func unregisterPrimaryTrayForBalloon() {
	primaryTrayHwnd.Store(0)
}

func drainBalloonQueue() []balloonPayload {
	notifyQueueMu.Lock()
	items := notifyQueue
	notifyQueue = nil
	notifyQueueMu.Unlock()
	return items
}

// RecordConflict stores recent lock conflict pushes for inspection.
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

// ListRecentConflicts returns recent lock conflict notifications received by this client.
func ListRecentConflicts() []protocol.LockConflictNotifyPush {
	conflictLogMu.Lock()
	defer conflictLogMu.Unlock()
	out := make([]protocol.LockConflictNotifyPush, len(recentConflicts))
	copy(out, recentConflicts)
	return out
}

// ShowLockConflictBalloon formats bidirectional conflict notices and queues a native Shell_NotifyIconW balloon.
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

func startNotifyPump() {
	ready := make(chan struct{})
	go func() {
		// Dedicated OS thread with a real Win32 message loop so the hidden window NEVER blocks HWND_BROADCAST messages from Office/Explorer.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		notifyIconH = loadHIconFromICO(AppIconBytes(), 32)
		if notifyIconH == 0 {
			notifyIconH, _, _ = procLoadIconW.Call(0, 32515)
		}

		className, _ := windows.UTF16PtrFromString("LanDriveNotifyPumpWnd")
		wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
			switch msg {
			case wmNotifyBalloon:
				for {
					notifyQueueMu.Lock()
					if len(notifyQueue) == 0 {
						notifyQueueMu.Unlock()
						break
					}
					item := notifyQueue[0]
					notifyQueue = notifyQueue[1:]
					notifyQueueMu.Unlock()

					var nid notifyIconDataW
					nid.cbSize = uint32(unsafe.Sizeof(nid))
					nid.hWnd = hwnd
					nid.uID = 2
					nid.uFlags = nifInfo | nifIcon | nifTip
					nid.hIcon = notifyIconH
					nid.uTimeout = 6000
					nid.dwInfoFlags = niifWarning
					copyUTF16(nid.szTip[:], "LanDrive 通知服务")
					copyUTF16(nid.szInfoTitle[:], item.title)
					copyUTF16(nid.szInfo[:], item.body)
					procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
				}
				return 0
			case wmNotifyQuit:
				var nid notifyIconDataW
				nid.cbSize = uint32(unsafe.Sizeof(nid))
				nid.hWnd = hwnd
				nid.uID = 2
				procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
				procDestroyWindow.Call(hwnd)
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
			lpszClassName: className,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		// HWND_MESSAGE (-3) message-only window does not even receive top-level HWND_BROADCAST stalls!
		hwndMessage := ^uintptr(2)
		hwnd, _, _ := procCreateWindowExW.Call(
			0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(className)),
			0, 0, 0, 0, 0, hwndMessage, 0, hInst, 0,
		)
		notifyHwnd.Store(hwnd)
		if hwnd != 0 {
			var addNid notifyIconDataW
			addNid.cbSize = uint32(unsafe.Sizeof(addNid))
			addNid.hWnd = hwnd
			addNid.uID = 2
			addNid.uFlags = nifIcon | nifTip | nifState
			addNid.dwState = nisHidden
			addNid.dwStateMask = nisHidden
			addNid.hIcon = notifyIconH
			copyUTF16(addNid.szTip[:], "LanDrive 通知服务")
			procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&addNid)))
		}
		close(ready)

		if hwnd == 0 {
			return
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
	}()
	<-ready
}

// ShowBalloonNotification displays a Windows 7/10/11 native Shell_NotifyIconW balloon without blocking caller threads.
func ShowBalloonNotification(title, body string) {
	notifyQueueMu.Lock()
	notifyQueue = append(notifyQueue, balloonPayload{title: title, body: body})
	notifyQueueMu.Unlock()

	if trayHwnd := primaryTrayHwnd.Load(); trayHwnd != 0 && primaryTrayMsg != 0 {
		procPostMessageUI.Call(trayHwnd, uintptr(primaryTrayMsg), 0, 0)
		return
	}
	notifyInitOnce.Do(startNotifyPump)
	hwnd := notifyHwnd.Load()
	if hwnd == 0 {
		return
	}
	procPostMessageUI.Call(hwnd, wmNotifyBalloon, 0, 0)
}

// CleanupBalloonIcon removes the transient notification icon on application exit.
func CleanupBalloonIcon() {
	unregisterPrimaryTrayForBalloon()
	if hwnd := notifyHwnd.Swap(0); hwnd != 0 {
		procPostMessageUI.Call(hwnd, wmNotifyQuit, 0, 0)
	}
}

func loadHIconFromICO(ico []byte, desiredPx int) uintptr {
	if len(ico) < 22 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count <= 0 || len(ico) < 6+count*16 {
		return 0
	}
	if desiredPx <= 0 {
		m, _, _ := procGetSystemMetricsUI.Call(49)
		desiredPx = int(m)
		if desiredPx <= 0 {
			desiredPx = 32
		}
	}
	bestIdx := -1
	bestDiff := 1 << 30
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		sz := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
		if imgOff < 0 || sz <= 0 || imgOff+sz > len(ico) {
			continue
		}
		diff := w - desiredPx
		if diff < 0 {
			diff = -diff + 1000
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
	sz := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
	imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
	frame := ico[imgOff : imgOff+sz]
	h, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		1,
		0x00030000,
		uintptr(desiredPx),
		uintptr(desiredPx),
		0,
	)
	return h
}

func OpenShellTarget(target string) {
	verb, _ := windows.UTF16PtrFromString("open")
	tgt, _ := windows.UTF16PtrFromString(target)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(tgt)), 0, 0, 1)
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
