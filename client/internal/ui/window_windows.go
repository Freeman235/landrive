//go:build windows

package ui

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"landrive/client/internal/applog"
)

var (
	modDwmapi               = windows.NewLazySystemDLL("dwmapi.dll")
	procDwmSetWindowAttr    = modDwmapi.NewProc("DwmSetWindowAttribute")
	procShowWindowUI        = modUser32.NewProc("ShowWindow")
	procSetForegroundWinUI  = modUser32.NewProc("SetForegroundWindow")
	procIsIconicUI          = modUser32.NewProc("IsIconic")
	procSendMessageUI       = modUser32.NewProc("SendMessageW")
)

const (
	swShow    = 5
	swRestore = 9
	wmSetIcon = 0x0080
)

// AppWindow manages the native desktop UI window (WebView2 on Win10/11, automatic browser fallback on Win7).
type AppWindow struct {
	mu      sync.Mutex
	url     string
	open    bool
	hwnd    uintptr
	closing bool
}

func NewAppWindow(url string) *AppWindow {
	return &AppWindow{url: url}
}

// Show brings an existing WebView2 window to foreground or creates a new one; falls back to default browser if WebView2 is absent (e.g. Win7).
func (aw *AppWindow) Show() {
	aw.mu.Lock()
	if aw.open && aw.hwnd != 0 {
		h := aw.hwnd
		aw.mu.Unlock()
		iconic, _, _ := procIsIconicUI.Call(h)
		if iconic != 0 {
			procShowWindowUI.Call(h, swRestore)
		} else {
			procShowWindowUI.Call(h, swShow)
		}
		procSetForegroundWinUI.Call(h)
		return
	}
	if aw.open {
		aw.mu.Unlock()
		return
	}
	aw.open = true
	targetURL := aw.url
	aw.mu.Unlock()

	go aw.runWebViewOrFallback(targetURL)
}

func (aw *AppWindow) runWebViewOrFallback(targetURL string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "LanDrive", "WebView2")
	_ = os.MkdirAll(dataPath, 0700)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "LanDrive",
			Width:  1120,
			Height: 720,
			Center: true,
		},
	})
	if w == nil {
		// Graceful Windows 7 / missing WebView2 fallback: open local control panel in system browser.
		aw.mu.Lock()
		aw.open = false
		aw.hwnd = 0
		aw.mu.Unlock()
		applog.Info("UI", "", "当前系统未安装 WebView2（如 Windows 7），已自动在默认浏览器中打开控制面板")
		OpenShellTarget(targetURL)
		return
	}

	hwnd := uintptr(w.Window())
	aw.mu.Lock()
	aw.hwnd = hwnd
	aw.mu.Unlock()

	applyDarkTitlebarAndIcon(hwnd)
	w.SetSize(1120, 720, webview2.HintNone)
	w.SetSize(920, 580, webview2.HintMin)
	w.Navigate(targetURL)
	w.Run()
	w.Destroy()

	aw.mu.Lock()
	aw.open = false
	aw.hwnd = 0
	aw.mu.Unlock()
}

func applyDarkTitlebarAndIcon(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	// Enable Windows 10/11 dark title bar (attribute 20 = DWMWA_USE_IMMERSIVE_DARK_MODE, fallback 19 for older Win10).
	var useDark uint32 = 1
	procDwmSetWindowAttr.Call(hwnd, 20, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))
	procDwmSetWindowAttr.Call(hwnd, 19, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))

	// Apply crisp embedded HD client icon to title bar & taskbar.
	if hSmall := loadHIconFromICO(AppIconBytes(), 16); hSmall != 0 {
		procSendMessageUI.Call(hwnd, wmSetIcon, 0, hSmall) // ICON_SMALL
	}
	if hBig := loadHIconFromICO(AppIconBytes(), 48); hBig != 0 {
		procSendMessageUI.Call(hwnd, wmSetIcon, 1, hBig) // ICON_BIG
	}
}
