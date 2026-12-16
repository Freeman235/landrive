//go:build windows

package ui

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procMessageBoxW      = modUser32.NewProc("MessageBoxW")
	procRegisterClassExW = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW  = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW   = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow    = modUser32.NewProc("DestroyWindow")
	procGetMessageW      = modUser32.NewProc("GetMessageW")
	procTranslateMessage = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW = modUser32.NewProc("DispatchMessageW")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")
)

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconInformation = 0x00000040
	mbIconWarning     = 0x00000030
	mbIconError       = 0x00000010
	mbTopMost         = 0x00040000
	idYes             = 6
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

type msgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

func messageBox(title, body string, flags uintptr) int {
	tPtr, _ := windows.UTF16PtrFromString(title)
	bPtr, _ := windows.UTF16PtrFromString(body)
	r, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), flags|mbTopMost)
	return int(r)
}

// ConfirmTOFUFingerprint prompts the user on first TLS connection to verify the 100-year server cert SHA-256 fingerprint.
func ConfirmTOFUFingerprint(serverAddr, prettyFP, _ string) bool {
	msg := fmt.Sprintf(
		"首次连接到 LanDrive 服务器 (%s)。\r\n\r\n服务端证书 SHA-256 指纹：\r\n%s\r\n\r\n请与服务端 Web 管理后台显示的指纹核对一致。\r\n是否信任该服务器并永久保存此指纹？",
		serverAddr, prettyFP,
	)
	return messageBox("LanDrive 安全指纹首次确认 (TOFU)", msg, mbYesNo|mbIconInformation) == idYes
}

// AlertFingerprintMismatch warns the user when a previously pinned server presents a different certificate.
func AlertFingerprintMismatch(serverAddr, expectedPretty, actualPretty string) {
	msg := fmt.Sprintf(
		"安全警告：服务器 (%s) 提供的证书指纹与本地已信任记录不一致！\r\n\r\n本地已保存指纹：\r\n%s\r\n\r\n当前收到指纹：\r\n%s\r\n\r\n已自动断开连接以防局域网中间人攻击。",
		serverAddr, expectedPretty, actualPretty,
	)
	messageBox("LanDrive 证书指纹不匹配告警", msg, mbOK|mbIconError)
}

// ShowInfoBox shows a clean native alert box.
func ShowInfoBox(title, body string, isErr bool) {
	icon := uintptr(mbIconInformation)
	if isErr {
		icon = mbIconWarning
	}
	messageBox(title, body, mbOK|icon)
}
