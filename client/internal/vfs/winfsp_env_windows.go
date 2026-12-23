//go:build windows

package vfs

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modKernel32VFS            = windows.NewLazySystemDLL("kernel32.dll")
	modShell32VFS             = windows.NewLazySystemDLL("shell32.dll")
	modUser32VFS              = windows.NewLazySystemDLL("user32.dll")
	modAdvapi32VFS            = windows.NewLazySystemDLL("advapi32.dll")
	modOle32VFS               = windows.NewLazySystemDLL("ole32.dll")
	procSetDllDirW            = modKernel32VFS.NewProc("SetDllDirectoryW")
	procGetLogicalDrives      = modKernel32VFS.NewProc("GetLogicalDrives")
	procQueryDosDeviceW       = modKernel32VFS.NewProc("QueryDosDeviceW")
	procDefineDosDeviceW      = modKernel32VFS.NewProc("DefineDosDeviceW")
	procSHChangeNotify        = modShell32VFS.NewProc("SHChangeNotify")
	procSHGetSpecialFolderLoc = modShell32VFS.NewProc("SHGetSpecialFolderLocation")
	procShellExecuteExW       = modShell32VFS.NewProc("ShellExecuteExW")
	procCoTaskMemFree         = modOle32VFS.NewProc("CoTaskMemFree")
	procSendMessageTimeoutW   = modUser32VFS.NewProc("SendMessageTimeoutW")
	procGetShellWindow        = modUser32VFS.NewProc("GetShellWindow")
	procGetWindowThreadPID    = modUser32VFS.NewProc("GetWindowThreadProcessId")
	procCreateProcessWithTokW = modAdvapi32VFS.NewProc("CreateProcessWithTokenW")
	procImpersonateLoggedOn   = modAdvapi32VFS.NewProc("ImpersonateLoggedOnUser")
	procRevertToSelf          = modAdvapi32VFS.NewProc("RevertToSelf")
)

const (
	shcneDriveAdd     = 0x00000100
	shcneDriveRemoved = 0x00000080
	shcneUpdateDir    = 0x00001000
	shcneUpdateItem   = 0x00002000
	shcnfIdList       = 0x0000
	shcnfPathW        = 0x0005
	shcnfFlush        = 0x1000
	csidlDrives       = 0x0011

	hwndBroadcast    = 0xFFFF
	wmDeviceChange   = 0x0219
	dbtDeviceArrival = 0x8000
	dbtDeviceRemove  = 0x8004
	dbtDevTypVolume  = 0x00000002
	smtoAbortIfHung  = 0x0002

	dddRawTargetPath       = 0x00000001
	dddRemoveDefinition    = 0x00000002
	dddExactMatchOnRemove  = 0x00000004
	dddNoBroadcastSystem   = 0x00000008
	createNoWindowFlag     = 0x08000000
	tokenLinkedTokenClass  = 19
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
	Installed          bool   `json:"installed"`
	DLLPath            string `json:"dll_path"`
	ServiceState       string `json:"service_state"`
	DriverState        string `json:"driver_state"`
	IsElevated         bool   `json:"is_elevated"`
	IsSystemService    bool   `json:"is_system_service"`
	ServiceMode        bool   `json:"service_mode"`
	ClientServiceState string `json:"client_service_state"`
	WoW64ProviderReady bool   `json:"wow64_provider_ready"`
	Ready              bool   `json:"ready"`
	DiagnosticMsg      string `json:"diagnostic_msg"`
}

const (
	ClientServiceName        = "LanDrive-Client"
	winfspNPRegPath          = `SYSTEM\CurrentControlSet\Services\WinFsp.Np\NetworkProvider`
	winfspWoW64ProviderValue = `%SystemRoot%\System32\winfsp-np.dll`
	uacSystemPolicyRegPath   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
)

// IsRunningAsSystem returns true if the current process runs under NT AUTHORITY\SYSTEM (S-1-5-18).
func IsRunningAsSystem() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	sysSid, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	return windows.EqualSid(tu.User.Sid, sysSid)
}

// ClientServiceState queries the Windows Service status of LanDrive-Client ("RUNNING", "STOPPED", "NOT_INSTALLED", ...).
func ClientServiceState() string {
	return queryServiceState(ClientServiceName)
}

// StartClientServiceDirect starts LanDrive-Client via sc.exe (requires Administrator privileges).
func StartClientServiceDirect() error {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	scPath := filepath.Join(sysRoot, "System32", "sc.exe")
	cmd := exec.Command(scPath, "start", ClientServiceName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		st := ClientServiceState()
		if st == "RUNNING" || st == "START_PENDING" {
			return nil
		}
		return fmt.Errorf("启动服务 %s 失败: %v (%s)", ClientServiceName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StartClientServiceElevated requests UAC once to start LanDrive-Client if it is installed but stopped.
func StartClientServiceElevated() error {
	if IsProcessElevated() {
		return StartClientServiceDirect()
	}
	return runElevatedSelf("--start-service")
}

// EnableLinkedConnections sets HKLM\...\Policies\System\EnableLinkedConnections=1 (idempotent)
// so mapped network drives created in elevated or standard UAC tokens stay shared across tokens after logon.
func EnableLinkedConnections() {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uacSystemPolicyRegPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetDWordValue("EnableLinkedConnections", 1)
}

// FindWinFspActiveBinDir prefers the active WinFsp SxS bin folder (containing both winfsp-x64.dll and winfsp-x86.dll),
// falling back to InstallDir\bin.
func FindWinFspActiveBinDir() string {
	regPaths := []string{`SOFTWARE\WOW6432Node\WinFsp`, `SOFTWARE\WinFsp`}
	for _, rp := range regPaths {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, rp, registry.QUERY_VALUE); err == nil {
			sxs, _, err2 := k.GetStringValue("SxsDir")
			k.Close()
			if err2 == nil && sxs != "" {
				bin := filepath.Join(sxs, "bin")
				if _, err3 := os.Stat(filepath.Join(bin, "winfsp-x64.dll")); err3 == nil {
					if _, err4 := os.Stat(filepath.Join(bin, "winfsp-x86.dll")); err4 == nil {
						return bin
					}
				}
			}
		}
	}
	return FindWinFspBinDir()
}

// IsWinFspWoW64ProviderReady reports whether WinFsp.Np\NetworkProvider\ProviderPath uses the WoW64-redirected
// %SystemRoot%\System32\winfsp-np.dll with matching x64 & x86 DLLs in System32 and SysWOW64 so 32-bit apps
// (e.g. WeCom, WPS, 32-bit Office) see mounted WinFsp network drives as connected instead of red-X disconnected.
func IsWinFspWoW64ProviderReady() bool {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "System32", "winfsp-np.dll")); err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "SysWOW64", "winfsp-np.dll")); err != nil {
		return false
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, winfspNPRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue("ProviderPath")
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(val), winfspWoW64ProviderValue)
}

func syncDLLFile(src, dst string) error {
	srcBytes, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if dstBytes, err := os.ReadFile(dst); err == nil && bytes.Equal(srcBytes, dstBytes) {
		return nil
	}
	if err := os.WriteFile(dst, srcBytes, 0644); err == nil {
		return nil
	}
	// If the existing DLL is loaded by explorer.exe or another process, Windows permits renaming it before replacing.
	oldPath := dst + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(dst, oldPath); err != nil {
		return err
	}
	if err := os.WriteFile(dst, srcBytes, 0644); err != nil {
		_ = os.Rename(oldPath, dst)
		return err
	}
	return nil
}

// RepairWinFspWoW64Provider copies winfsp-x64.dll -> System32\winfsp-np.dll and winfsp-x86.dll -> SysWOW64\winfsp-np.dll,
// then sets HKLM\...\WinFsp.Np\NetworkProvider\ProviderPath to %SystemRoot%\System32\winfsp-np.dll (REG_EXPAND_SZ).
// Must be invoked with Administrator privileges.
func RepairWinFspWoW64Provider() error {
	binDir := FindWinFspActiveBinDir()
	if binDir == "" {
		return fmt.Errorf("未检测到 WinFsp 安装目录")
	}
	srcX64 := filepath.Join(binDir, "winfsp-x64.dll")
	srcX86 := filepath.Join(binDir, "winfsp-x86.dll")
	if _, err := os.Stat(srcX64); err != nil {
		return fmt.Errorf("缺少 winfsp-x64.dll: %w", err)
	}
	if _, err := os.Stat(srcX86); err != nil {
		return fmt.Errorf("缺少 winfsp-x86.dll: %w", err)
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	dstX64 := filepath.Join(sysRoot, "System32", "winfsp-np.dll")
	dstX86 := filepath.Join(sysRoot, "SysWOW64", "winfsp-np.dll")
	if err := syncDLLFile(srcX64, dstX64); err != nil {
		return fmt.Errorf("写入 System32\\winfsp-np.dll 失败: %w", err)
	}
	if err := syncDLLFile(srcX86, dstX86); err != nil {
		return fmt.Errorf("写入 SysWOW64\\winfsp-np.dll 失败: %w", err)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, winfspNPRegPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 WinFsp.Np 注册表项失败: %w", err)
	}
	defer k.Close()
	if err := k.SetExpandStringValue("ProviderPath", winfspWoW64ProviderValue); err != nil {
		return fmt.Errorf("写入 ProviderPath 失败: %w", err)
	}
	return nil
}

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

func runElevatedSelf(args string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exePath)
	argsPtr, _ := windows.UTF16PtrFromString(args)
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))

	const seeMaskNoCloseProcess = 0x00000040
	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: argsPtr,
		lpDirectory:  dirPtr,
		nShow:        0, // SW_HIDE
	}
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		if callErr == windows.ERROR_CANCELLED {
			return fmt.Errorf("已取消管理员授权，无法修复 WinFsp 32位网络盘支持")
		}
		return fmt.Errorf("请求管理员权限失败: %v", callErr)
	}
	if sei.hProcess != 0 {
		defer windows.CloseHandle(sei.hProcess)
		_, _ = windows.WaitForSingleObject(sei.hProcess, 20000)
		var exitCode uint32
		if err := windows.GetExitCodeProcess(sei.hProcess, &exitCode); err == nil && exitCode != 0 {
			return fmt.Errorf("提权修复进程返回错误码 %d", exitCode)
		}
	}
	return nil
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

func findWinFspDriverServiceName() string {
	regPaths := []string{`SOFTWARE\WOW6432Node\WinFsp`, `SOFTWARE\WinFsp`}
	for _, rp := range regPaths {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, rp, registry.QUERY_VALUE); err == nil {
			sxs, _, err2 := k.GetStringValue("SxsDir")
			k.Close()
			if err2 == nil && sxs != "" {
				base := filepath.Base(strings.TrimRight(sxs, `\/`))
				if strings.HasPrefix(strings.ToLower(base), "sxs.") {
					return "WinFsp+" + base[4:]
				}
			}
		}
	}
	return "WinFsp"
}

// EnsureWinFspEnv prepares DLL search path and checks WinFsp driver/service readiness so mounting works immediately without reboot.
func EnsureWinFspEnv() WinFspStatus {
	isSys := IsRunningAsSystem()
	st := WinFspStatus{
		IsElevated:         IsProcessElevated(),
		IsSystemService:    isSys,
		ServiceMode:        isSys,
		ClientServiceState: ClientServiceState(),
	}
	binDir := FindWinFspBinDir()
	if binDir != "" {
		st.Installed = true
		st.DLLPath = filepath.Join(binDir, "winfsp-x64.dll")
		if ptr, err := windows.UTF16PtrFromString(binDir); err == nil {
			procSetDllDirW.Call(uintptr(unsafe.Pointer(ptr)))
		}
		pathEnv := os.Getenv("PATH")
		if !strings.Contains(strings.ToLower(pathEnv), strings.ToLower(binDir)) {
			_ = os.Setenv("PATH", binDir+";"+pathEnv)
		}
	}

	st.ServiceState = queryServiceState("WinFsp.Launcher")
	drvName := findWinFspDriverServiceName()
	st.DriverState = queryServiceState(drvName)
	if st.DriverState == "NOT_INSTALLED" && drvName != "WinFsp" {
		st.DriverState = queryServiceState("WinFsp")
	}
	st.WoW64ProviderReady = IsWinFspWoW64ProviderReady()

	if st.Installed {
		st.Ready = true
		if st.IsSystemService {
			if st.WoW64ProviderReady {
				st.DiagnosticMsg = "系统服务模式 (SYSTEM) 已就绪：本地盘 Mount Manager (\\\\.\\X:) 与网络盘均原生全局可见（NTFS + 32 位软件兼容）"
			} else {
				st.DiagnosticMsg = "系统服务模式 (SYSTEM) 已就绪：本地盘与网络盘全局可见（可点击「修复 WinFsp 驱动」启用 32 位软件网络盘兼容）"
			}
		} else if st.IsElevated {
			if st.WoW64ProviderReady {
				st.DiagnosticMsg = "管理员权限已激活：本地磁盘自动通过 Mount Manager (\\\\.\\X:) 全局挂载（支持 NTFS 标识与 IDE/Git 路径解析，含 32 位软件网络盘支持）"
			} else {
				st.DiagnosticMsg = "管理员权限已激活：本地磁盘自动通过 Mount Manager (\\\\.\\X:) 全局挂载（可点击「修复 WinFsp 驱动」启用 32 位软件网络盘兼容）"
			}
		} else if st.ServiceState == "RUNNING" || st.DriverState == "RUNNING" {
			if st.WoW64ProviderReady {
				st.DiagnosticMsg = "WinFsp 驱动已就绪（含 32 位软件网络盘支持）"
			} else {
				st.DiagnosticMsg = "WinFsp 驱动已就绪（可点击「修复 WinFsp 驱动」启用 32 位软件网络盘兼容）"
			}
		} else {
			st.DiagnosticMsg = "WinFsp 已安装（挂载时将自动激活驱动）"
		}
	} else {
		st.DiagnosticMsg = "未检测到 WinFsp 驱动，请重新运行 LanDrive 安装包安装 WinFsp"
	}
	return st
}

// RepairWinFspElevated starts WinFsp driver services and configures the WoW64 dual-arch network provider.
// Intended to be called in an elevated context (installer or --repair-winfsp helper).
func RepairWinFspElevated() error {
	scPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "sc.exe")
	drvName := findWinFspDriverServiceName()
	for _, svcName := range []string{drvName, "WinFsp", "WinFsp.Launcher"} {
		cmd := exec.Command(scPath, "start", svcName)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}
	EnableLinkedConnections()
	return RepairWinFspWoW64Provider()
}

// LaunchElevatedSelf starts a fresh elevated instance of the current executable via UAC ("runas") without blocking.
// Returns an error immediately if the user cancels UAC so the current instance can remain running safely.
func LaunchElevatedSelf(extraArgs ...string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	parts := make([]string, 0, len(extraArgs))
	for _, a := range extraArgs {
		if strings.ContainsAny(a, " \t\"") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exePath)
	argsPtr, _ := windows.UTF16PtrFromString(strings.Join(parts, " "))
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))

	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: argsPtr,
		lpDirectory:  dirPtr,
		nShow:        1, // SW_SHOWNORMAL
	}
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		if callErr == windows.ERROR_CANCELLED {
			return fmt.Errorf("已取消管理员授权")
		}
		return fmt.Errorf("请求管理员权限失败: %v", callErr)
	}
	return nil
}

// WaitForPIDExit waits up to timeout for an exiting previous instance PID to terminate cleanly
// before the restarted instance acquires the single-instance mutex and mounts drives.
func WaitForPIDExit(pid int, timeout time.Duration) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 10000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

// RepairWinFspService starts WinFsp services and ensures 32-bit WoW64 network provider compatibility
// (requesting UAC elevation via --repair-winfsp only when needed).
func RepairWinFspService() (WinFspStatus, error) {
	st := EnsureWinFspEnv()
	if !st.Installed {
		return st, fmt.Errorf("未检测到 WinFsp 驱动安装目录")
	}
	needElevatedFix := !st.WoW64ProviderReady || (st.ServiceState != "RUNNING" && st.DriverState != "RUNNING")
	if needElevatedFix {
		if IsProcessElevated() {
			if err := RepairWinFspElevated(); err != nil {
				return EnsureWinFspEnv(), err
			}
		} else {
			if err := runElevatedSelf("--repair-winfsp"); err != nil {
				return EnsureWinFspEnv(), err
			}
		}
	}
	st = EnsureWinFspEnv()
	if !st.Installed {
		return st, fmt.Errorf("未检测到 WinFsp 驱动安装目录")
	}
	return st, nil
}

// queryServiceState opens SCM with read-only SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS so standard non-admin users get accurate state.
func queryServiceState(name string) string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "UNKNOWN"
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "UNKNOWN"
	}
	svc, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "NOT_INSTALLED"
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return "UNKNOWN"
	}
	switch status.CurrentState {
	case windows.SERVICE_RUNNING:
		return "RUNNING"
	case windows.SERVICE_STOPPED:
		return "STOPPED"
	case windows.SERVICE_START_PENDING:
		return "START_PENDING"
	default:
		return fmt.Sprintf("STATE_%d", status.CurrentState)
	}
}

// IsProcessElevated returns true if the current process runs with an elevated Administrator UAC token.
func IsProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

// openLinkedStandardUserToken returns a non-elevated desktop user token corresponding to the current
// elevated UAC Administrator session. It prefers TokenLinkedToken (works at logon even before explorer.exe
// creates its shell window) and falls back to explorer.exe's process token.
func openLinkedStandardUserToken() (windows.Token, bool) {
	var curTok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &curTok); err == nil {
		defer curTok.Close()
		var linked windows.Token
		var retLen uint32
		if err := windows.GetTokenInformation(
			curTok,
			tokenLinkedTokenClass,
			(*byte)(unsafe.Pointer(&linked)),
			uint32(unsafe.Sizeof(linked)),
			&retLen,
		); err == nil && linked != 0 {
			if !linked.IsElevated() {
				return linked, true
			}
			_ = linked.Close()
		}
	}

	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd != 0 {
		var shellPID uint32
		procGetWindowThreadPID.Call(shellHwnd, uintptr(unsafe.Pointer(&shellPID)))
		if shellPID != 0 {
			if hShellProc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, shellPID); err == nil {
				defer windows.CloseHandle(hShellProc)
				var hShellTok windows.Token
				if err := windows.OpenProcessToken(hShellProc, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &hShellTok); err == nil {
					if !hShellTok.IsElevated() {
						return hShellTok, true
					}
					_ = hShellTok.Close()
				}
			}
		}
	}
	return 0, false
}

func launchSelfInStandardUserSession(hideWindow, wait bool, extraArgs ...string) bool {
	exePath, err := os.Executable()
	if err != nil {
		return false
	}
	userTok, ok := openLinkedStandardUserToken()
	if !ok {
		return false
	}
	defer userTok.Close()

	var hPrimary windows.Token
	const access = 0x0001 | 0x0002 | 0x0008 | 0x0080 | 0x0100 // ASSIGN_PRIMARY|DUPLICATE|QUERY|ADJUST_DEFAULT|ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(userTok, access, nil, windows.SecurityImpersonation, windows.TokenPrimary, &hPrimary); err != nil {
		return false
	}
	defer hPrimary.Close()

	parts := make([]string, 0, len(extraArgs)+1)
	parts = append(parts, `"`+exePath+`"`)
	for _, a := range extraArgs {
		if strings.ContainsAny(a, " \t\"") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	cmdLine := strings.Join(parts, " ")
	appPtr, _ := windows.UTF16PtrFromString(exePath)
	cmdPtr, _ := windows.UTF16PtrFromString(cmdLine)
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	var createFlags uintptr
	if hideWindow {
		createFlags = createNoWindowFlag
	}

	r, _, _ := procCreateProcessWithTokW.Call(
		uintptr(hPrimary),
		0,
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(cmdPtr)),
		createFlags,
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r == 0 {
		return false
	}
	if wait && pi.Process != 0 {
		_, _ = windows.WaitForSingleObject(pi.Process, 5000)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return true
}

// QueryDosDeviceTarget returns the first NT device target path currently bound to driveLetter (e.g. "Z:").
func QueryDosDeviceTarget(driveLetter string) string {
	dl := strings.TrimRight(strings.TrimSpace(driveLetter), `\`)
	if dl == "" {
		return ""
	}
	devPtr, err := windows.UTF16PtrFromString(dl)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 1024)
	r, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

// DefineDosDeviceRaw creates or removes a raw NT DosDevice symbolic link in the current logon session.
func DefineDosDeviceRaw(driveLetter, ntTarget string, remove bool) error {
	dl := strings.TrimRight(strings.TrimSpace(driveLetter), `\`)
	if len(dl) != 2 || dl[1] != ':' {
		return fmt.Errorf("invalid drive letter: %q", driveLetter)
	}
	devPtr, err := windows.UTF16PtrFromString(dl)
	if err != nil {
		return err
	}
	var targetPtr *uint16
	if ntTarget != "" {
		targetPtr, err = windows.UTF16PtrFromString(ntTarget)
		if err != nil {
			return err
		}
	}
	var flags uintptr = dddRawTargetPath | dddNoBroadcastSystem
	if remove {
		flags |= dddRemoveDefinition
		if ntTarget != "" {
			flags |= dddExactMatchOnRemove
		}
	}
	r, _, callErr := procDefineDosDeviceW.Call(flags, uintptr(unsafe.Pointer(devPtr)), uintptr(unsafe.Pointer(targetPtr)))
	if r == 0 {
		return callErr
	}
	return nil
}

// MirrorDriveToLinkedUserSession mirrors a WinFsp network drive DosDevice symlink from an elevated Admin LUID
// into the linked standard desktop user LUID so Explorer, RustyFiles, 32-bit apps, and non-elevated IDEs can
// access the network drive immediately without rebooting.
func MirrorDriveToLinkedUserSession(driveLetter, volumePrefix string) (string, bool) {
	if !IsProcessElevated() {
		return "", false
	}
	dl := strings.TrimRight(strings.TrimSpace(driveLetter), `\`)
	if len(dl) != 2 || dl[1] != ':' {
		return "", false
	}
	target := QueryDosDeviceTarget(dl)
	if target == "" && strings.TrimSpace(volumePrefix) != "" {
		vp := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(volumePrefix), "/", `\`), `\`)
		if vp != "" {
			target = `\Device\Mup\` + vp
		}
	}
	if target == "" {
		return "", false
	}
	// Primary path: spawn a tiny hidden self-helper inside the standard user's exact token/LUID.
	if launchSelfInStandardUserSession(true, true, "--mirror-drive="+dl, "--mirror-target="+target) {
		return target, true
	}
	// Fallback path: impersonate linked token directly and call DefineDosDeviceW.
	userTok, ok := openLinkedStandardUserToken()
	if !ok {
		return "", false
	}
	defer userTok.Close()
	var impTok windows.Token
	if err := windows.DuplicateTokenEx(userTok, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &impTok); err != nil {
		return "", false
	}
	defer impTok.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := procImpersonateLoggedOn.Call(uintptr(impTok)); r == 0 {
		return "", false
	}
	defer procRevertToSelf.Call()
	if err := DefineDosDeviceRaw(dl, target, false); err != nil {
		return "", false
	}
	return target, true
}

// RemoveMirroredUserDrive cleans up a previously mirrored DosDevice symlink from the linked standard user LUID.
func RemoveMirroredUserDrive(driveLetter, mirroredTarget string) {
	if !IsProcessElevated() || strings.TrimSpace(mirroredTarget) == "" {
		return
	}
	dl := strings.TrimRight(strings.TrimSpace(driveLetter), `\`)
	if len(dl) != 2 || dl[1] != ':' {
		return
	}
	if launchSelfInStandardUserSession(true, true, "--unmirror-drive="+dl, "--mirror-target="+mirroredTarget) {
		return
	}
	userTok, ok := openLinkedStandardUserToken()
	if !ok {
		return
	}
	defer userTok.Close()
	var impTok windows.Token
	if err := windows.DuplicateTokenEx(userTok, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &impTok); err != nil {
		return
	}
	defer impTok.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := procImpersonateLoggedOn.Call(uintptr(impTok)); r == 0 {
		return
	}
	defer procRevertToSelf.Call()
	_ = DefineDosDeviceRaw(dl, mirroredTarget, true)
}

// TryRelaunchNonElevated drops UAC elevation by duplicating the desktop shell (explorer.exe) primary token
// via documented Win32 CreateProcessWithTokenW so mounted WinFsp drives immediately appear in File Explorer without rebooting.
func TryRelaunchNonElevated(extraArgs ...string) bool {
	args := make([]string, 0, len(extraArgs)+1)
	args = append(args, "--no-deelevate")
	for _, a := range extraArgs {
		if a == "--no-deelevate" {
			continue
		}
		args = append(args, a)
	}
	return launchSelfInStandardUserSession(false, false, args...)
}

func mountPoints2SubKey(volumePrefix string) string {
	p := strings.TrimSpace(strings.ReplaceAll(volumePrefix, "/", `\`))
	p = strings.TrimLeft(p, `\`)
	p = strings.TrimRight(p, `\`)
	if p == "" {
		return ""
	}
	return "##" + strings.ReplaceAll(p, `\`, "#")
}

// SetNetworkDriveFriendlyLabel writes Explorer's HKCU MountPoints2 _LabelFromReg so Windows Explorer
// and Files App display a clean drive name ("绿联NAS (Y:)") without the redundant "(\\landrive)" suffix,
// while preserving DRIVE_REMOTE network drive semantics.
func SetNetworkDriveFriendlyLabel(volumePrefix, friendlyName string) {
	subKey := mountPoints2SubKey(volumePrefix)
	label := strings.TrimSpace(friendlyName)
	if subKey == "" || label == "" {
		return
	}
	regPath := `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\` + subKey
	k, _, err := registry.CreateKey(registry.CURRENT_USER, regPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	_ = k.SetStringValue("_LabelFromReg", label)
	_ = k.Close()
}

// NotifyExplorerDriveAdded broadcasts SHCNE_DRIVEADD, SHCNE_UPDATEDIR (This PC), and synchronous marshaled WM_DEVICECHANGE
// so Explorer displays the newly mounted drive immediately without reboot.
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
		if added {
			procSHChangeNotify.Call(shcneUpdateItem, shcnfPathW|shcnfFlush, uintptr(unsafe.Pointer(ptr)), 0)
		}
	}

	// Also refresh the "This PC" (CSIDL_DRIVES) shell folder so open Explorer windows update immediately.
	var pidl uintptr
	if r, _, _ := procSHGetSpecialFolderLoc.Call(0, csidlDrives, uintptr(unsafe.Pointer(&pidl))); r == 0 && pidl != 0 {
		procSHChangeNotify.Call(shcneUpdateDir, shcnfIdList|shcnfFlush, pidl, 0)
		procCoTaskMemFree.Call(pidl)
	}

	// Use SendMessageTimeoutW (not SendNotifyMessageW) so DEV_BROADCAST_VOLUME pointer is properly marshaled across processes.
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
	var res uintptr
	procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmDeviceChange,
		wParam,
		uintptr(unsafe.Pointer(&vol)),
		smtoAbortIfHung,
		1000,
		uintptr(unsafe.Pointer(&res)),
	)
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
