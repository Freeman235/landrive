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
	modGdi32UI              = windows.NewLazySystemDLL("gdi32.dll")
	procDwmSetWindowAttr    = modDwmapi.NewProc("DwmSetWindowAttribute")
	procShowWindowUI        = modUser32.NewProc("ShowWindow")
	procSetForegroundWinUI  = modUser32.NewProc("SetForegroundWindow")
	procIsIconicUI          = modUser32.NewProc("IsIconic")
	procSendMessageUI       = modUser32.NewProc("SendMessageW")
	procSetWindowPosUI      = modUser32.NewProc("SetWindowPos")
	procGetDpiForWindowUI   = modUser32.NewProc("GetDpiForWindow")
	procGetDCUI             = modUser32.NewProc("GetDC")
	procReleaseDCUI         = modUser32.NewProc("ReleaseDC")
	procMonitorFromWindowUI = modUser32.NewProc("MonitorFromWindow")
	procGetMonitorInfoWUI   = modUser32.NewProc("GetMonitorInfoW")
	procDestroyIconUI       = modUser32.NewProc("DestroyIcon")
	procGetDeviceCapsUI     = modGdi32UI.NewProc("GetDeviceCaps")

	appIconOnce   sync.Once
	appIconSmallH uintptr
	appIconBigH   uintptr
)

const (
	swShow                  = 5
	swRestore               = 9
	wmSetIcon               = 0x0080
	swpNoZOrder             = 0x0004
	swpNoActivate           = 0x0010
	logPixelsX              = 88
	monitorDefaultToNearest = 2
)

type winRect struct {
	Left, Top, Right, Bottom int32
}

type monitorInfo struct {
	cbSize    uint32
	rcMonitor winRect
	rcWork    winRect
	dwFlags   uint32
}

// AppWindow manages the native desktop UI window (WebView2 on Win10/11, automatic browser fallback on Win7).
type AppWindow struct {
	mu       sync.Mutex
	url      string
	open     bool
	hwnd     uintptr
	closing  bool
	OnClosed func()
}

func NewAppWindow(url string) *AppWindow {
	return &AppWindow{url: url}
}

// SetURL updates the target URL used when opening the window (for example after the background service restarts).
func (aw *AppWindow) SetURL(u string) {
	aw.mu.Lock()
	aw.url = u
	aw.mu.Unlock()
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
	targetURL := aw.url
	if targetURL == "" {
		aw.mu.Unlock()
		ShowInfoBox("LanDrive 后台服务正在启动", "LanDrive 后台挂载服务仍在初始化中，请数秒后再次双击托盘图标打开控制台。", false)
		return
	}
	aw.open = true
	aw.mu.Unlock()

	go aw.runWebViewOrFallback(targetURL)
}

func (aw *AppWindow) runWebViewOrFallback(targetURL string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "LanDrive", "WebView2")
	_ = os.MkdirAll(dataPath, 0700)

	// Pre-compute DPI-scaled physical window size because go-webview2 passes raw physical pixels on PerMonitorV2 displays.
	initScale := getSystemDPIScale()
	initW := uint(float64(1180) * initScale)
	initH := uint(float64(740) * initScale)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "LanDrive",
			Width:  initW,
			Height: initH,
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
	applyDPIScaledBounds(w, hwnd)
	w.Navigate(targetURL)
	w.Run()
	w.Destroy()

	aw.mu.Lock()
	aw.open = false
	aw.hwnd = 0
	onClosed := aw.OnClosed
	aw.mu.Unlock()
	if onClosed != nil {
		onClosed()
	}
}

func getSystemDPIScale() float64 {
	dc, _, _ := procGetDCUI.Call(0)
	if dc == 0 {
		return 1.0
	}
	defer procReleaseDCUI.Call(0, dc)
	dpi, _, _ := procGetDeviceCapsUI.Call(dc, logPixelsX)
	if dpi < 96 {
		return 1.0
	}
	return float64(dpi) / 96.0
}

func getWindowDPIScale(hwnd uintptr) float64 {
	if hwnd != 0 && procGetDpiForWindowUI.Find() == nil {
		dpi, _, _ := procGetDpiForWindowUI.Call(hwnd)
		if dpi >= 96 {
			return float64(dpi) / 96.0
		}
	}
	return getSystemDPIScale()
}

func applyDPIScaledBounds(w webview2.WebView, hwnd uintptr) {
	scale := getWindowDPIScale(hwnd)
	targetW := int(float64(1180) * scale)
	targetH := int(float64(740) * scale)
	minW := int(float64(940) * scale)
	minH := int(float64(580) * scale)

	// Clamp cleanly to the active monitor's work area (minus taskbar) and center on screen.
	var work winRect
	hasWork := false
	if hwnd != 0 {
		mon, _, _ := procMonitorFromWindowUI.Call(hwnd, monitorDefaultToNearest)
		if mon != 0 {
			var mi monitorInfo
			mi.cbSize = uint32(unsafe.Sizeof(mi))
			if r, _, _ := procGetMonitorInfoWUI.Call(mon, uintptr(unsafe.Pointer(&mi))); r != 0 {
				work = mi.rcWork
				hasWork = true
			}
		}
	}
	if hasWork {
		workW := int(work.Right - work.Left)
		workH := int(work.Bottom - work.Top)
		maxW := int(float64(workW) * 0.94)
		maxH := int(float64(workH) * 0.94)
		if targetW > maxW && maxW > 400 {
			targetW = maxW
		}
		if targetH > maxH && maxH > 320 {
			targetH = maxH
		}
		if minW > targetW {
			minW = targetW
		}
		if minH > targetH {
			minH = targetH
		}
	}

	w.SetSize(minW, minH, webview2.HintMin)
	w.SetSize(targetW, targetH, webview2.HintNone)

	if hasWork && hwnd != 0 {
		x := int(work.Left) + (int(work.Right-work.Left)-targetW)/2
		y := int(work.Top) + (int(work.Bottom-work.Top)-targetH)/2
		procSetWindowPosUI.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(targetW), uintptr(targetH), swpNoZOrder|swpNoActivate)
	}
}

func applyDarkTitlebarAndIcon(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	// Enable Windows 10/11 dark title bar (attribute 20 = DWMWA_USE_IMMERSIVE_DARK_MODE, fallback 19 for older Win10).
	var useDark uint32 = 1
	procDwmSetWindowAttr.Call(hwnd, 20, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))
	procDwmSetWindowAttr.Call(hwnd, 19, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))

	// Apply crisp embedded HD client icon to title bar & taskbar (cached to prevent GDI handle leaks).
	appIconOnce.Do(func() {
		appIconSmallH = loadHIconFromICO(AppIconBytes(), 16)
		appIconBigH = loadHIconFromICO(AppIconBytes(), 48)
	})
	if appIconSmallH != 0 {
		procSendMessageUI.Call(hwnd, wmSetIcon, 0, appIconSmallH) // ICON_SMALL
	}
	if appIconBigH != 0 {
		procSendMessageUI.Call(hwnd, wmSetIcon, 1, appIconBigH) // ICON_BIG
	}
}

// CleanupWindowIcons releases cached window HICON GDI handles on application exit.
func CleanupWindowIcons() {
	if appIconSmallH != 0 {
		procDestroyIconUI.Call(appIconSmallH)
		appIconSmallH = 0
	}
	if appIconBigH != 0 {
		procDestroyIconUI.Call(appIconBigH)
		appIconBigH = 0
	}
}
