//go:build windows

package vfs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	modKernel32VFS       = windows.NewLazySystemDLL("kernel32.dll")
	modShell32VFS        = windows.NewLazySystemDLL("shell32.dll")
	modUser32VFS         = windows.NewLazySystemDLL("user32.dll")
	procSetDllDirW       = modKernel32VFS.NewProc("SetDllDirectoryW")
	procGetLogicalDrives = modKernel32VFS.NewProc("GetLogicalDrives")
	procSHChangeNotify   = modShell32VFS.NewProc("SHChangeNotify")
	procSendNotifyMsgW   = modUser32VFS.NewProc("SendNotifyMessageW")
)

const (
	shcneDriveAdd     = 0x00000100
	shcneDriveRemoved = 0x00000080
	shcnfPathW        = 0x0005
	shcnfFlush        = 0x1000

	hwndBroadcast    = 0xFFFF
	wmDeviceChange   = 0x0219
	dbtDeviceArrival = 0x8000
	dbtDeviceRemove  = 0x8004
	dbtDevTypVolume  = 0x00000002
)

type devBroadcastVolume struct {
	size       uint32
	deviceType uint32
	reserved   uint32
	unitMask   uint32
	flags      uint16
}

// WinFspStatus reports driver installation, service state, and elevation diagnostics.
type WinFspStatus struct {
	Installed     bool   `json:"installed"`
	DLLPath       string `json:"dll_path"`
	ServiceState  string `json:"service_state"`
	DriverState   string `json:"driver_state"`
	IsElevated    bool   `json:"is_elevated"`
	Ready         bool   `json:"ready"`
	DiagnosticMsg string `json:"diagnostic_msg"`
}

// FindWinFspBinDir locates the WinFsp bin folder from registry or standard Program Files paths.
func FindWinFspBinDir() string {
	regPaths := []struct {
		key  registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\WinFsp`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WinFsp`},
	}
	for _, rp := range regPaths {
		if k, err := registry.OpenKey(rp.key, rp.path, registry.QUERY_VALUE); err == nil {
			dir, _, err2 := k.GetStringValue("InstallDir")
			k.Close()
			if err2 == nil && dir != "" {
				bin := filepath.Join(dir, "bin")
				if _, err3 := os.Stat(filepath.Join(bin, "winfsp-x64.dll")); err3 == nil {
					return bin
				}
			}
		}
	}
	candidates := []string{
		`C:\Program Files (x86)\WinFsp\bin`,
		`C:\Program Files\WinFsp\bin`,
	}
	for _, bin := range candidates {
		if _, err := os.Stat(filepath.Join(bin, "winfsp-x64.dll")); err == nil {
			return bin
		}
	}
	return ""
}

// EnsureWinFspEnv prepares DLL search path and checks WinFsp driver/service readiness so mounting works immediately without reboot.
func EnsureWinFspEnv() WinFspStatus {
	st := WinFspStatus{
		IsElevated: isCurrentProcessElevated(),
	}
	binDir := FindWinFspBinDir()
	if binDir != "" {
		st.Installed = true
		st.DLLPath = filepath.Join(binDir, "winfsp-x64.dll")
		// Register WinFsp bin directory dynamically so newly installed WinFsp works without restarting PC or Explorer.
		if ptr, err := windows.UTF16PtrFromString(binDir); err == nil {
			procSetDllDirW.Call(uintptr(unsafe.Pointer(ptr)))
		}
		pathEnv := os.Getenv("PATH")
		if !strings.Contains(strings.ToLower(pathEnv), strings.ToLower(binDir)) {
			_ = os.Setenv("PATH", binDir+";"+pathEnv)
		}
	}

	st.ServiceState = queryServiceState("WinFsp.Launcher")
	st.DriverState = queryServiceState("WinFsp")

	if st.Installed {
		st.Ready = true
		if st.IsElevated {
			st.DiagnosticMsg = "当前以管理员权限运行：若普通资源管理器看不到盘符，请以普通用户身份启动客户端"
		} else if st.ServiceState == "RUNNING" || st.DriverState == "RUNNING" {
			st.DiagnosticMsg = "WinFsp 驱动已就绪"
		} else {
			st.DiagnosticMsg = "WinFsp 已安装（挂载时将自动激活驱动）"
		}
	} else {
		st.DiagnosticMsg = "未检测到 WinFsp 驱动，请重新运行 LanDrive 安装包安装 WinFsp"
	}
	return st
}

// RepairWinFspService attempts to start WinFsp.Launcher and WinFsp kernel driver services without rebooting.
func RepairWinFspService() (WinFspStatus, error) {
	scPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "sc.exe")
	for _, svcName := range []string{"WinFsp", "WinFsp.Launcher"} {
		cmd := exec.Command(scPath, "start", svcName)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}
	st := EnsureWinFspEnv()
	if !st.Installed {
		return st, fmt.Errorf("未检测到 WinFsp 驱动安装目录")
	}
	return st, nil
}

func queryServiceState(name string) string {
	m, err := mgr.Connect()
	if err != nil {
		return "UNKNOWN"
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return "NOT_INSTALLED"
	}
	defer s.Close()
	q, err := s.Query()
	if err != nil {
		return "UNKNOWN"
	}
	switch q.State {
	case 4:
		return "RUNNING"
	case 1:
		return "STOPPED"
	case 2:
		return "START_PENDING"
	default:
		return fmt.Sprintf("STATE_%d", q.State)
	}
}

func isCurrentProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

// NotifyExplorerDriveAdded broadcasts SHCNE_DRIVEADD and WM_DEVICECHANGE so Explorer displays the mounted drive immediately without reboot.
func NotifyExplorerDriveAdded(drive string) {
	notifyExplorerDrive(drive, true)
}

// NotifyExplorerDriveRemoved notifies Explorer to remove the unmounted drive icon immediately.
func NotifyExplorerDriveRemoved(drive string) {
	notifyExplorerDrive(drive, false)
}

func notifyExplorerDrive(drive string, added bool) {
	d := strings.ToUpper(strings.TrimSpace(drive))
	if len(d) < 2 || d[0] < 'A' || d[0] > 'Z' || d[1] != ':' {
		return
	}
	root := d[:2] + `\`
	if ptr, err := windows.UTF16PtrFromString(root); err == nil {
		evt := uintptr(shcneDriveRemoved)
		if added {
			evt = uintptr(shcneDriveAdd)
		}
		procSHChangeNotify.Call(evt, shcnfPathW|shcnfFlush, uintptr(unsafe.Pointer(ptr)), 0)
	}

	mask := uint32(1) << uint(d[0]-'A')
	vol := devBroadcastVolume{
		size:       uint32(unsafe.Sizeof(devBroadcastVolume{})),
		deviceType: dbtDevTypVolume,
		unitMask:   mask,
	}
	wParam := uintptr(dbtDeviceRemove)
	if added {
		wParam = uintptr(dbtDeviceArrival)
	}
	procSendNotifyMsgW.Call(hwndBroadcast, wmDeviceChange, wParam, uintptr(unsafe.Pointer(&vol)))
}

// ListAvailableDrives returns unused Windows drive letters (D:..Z:), always keeping includeCurrent selectable.
func ListAvailableDrives(includeCurrent string) []string {
	cur := strings.ToUpper(strings.TrimSpace(includeCurrent))
	r, _, _ := procGetLogicalDrives.Call()
	usedMask := uint32(r)

	out := make([]string, 0, 23)
	for ch := byte('D'); ch <= 'Z'; ch++ {
		letter := string([]byte{ch, ':'})
		inUse := (usedMask & (1 << uint(ch-'A'))) != 0
		if !inUse || letter == cur {
			out = append(out, letter)
		}
	}
	return out
}

// IsDriveLetterInUse checks whether a Windows drive letter is currently occupied.
func IsDriveLetterInUse(drive string) bool {
	d := strings.ToUpper(strings.TrimSpace(drive))
	if len(d) < 2 || d[0] < 'A' || d[0] > 'Z' {
		return false
	}
	r, _, _ := procGetLogicalDrives.Call()
	return (uint32(r) & (1 << uint(d[0]-'A'))) != 0
}
