//go:build windows

package winfs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32ACL          = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar = modKernel32ACL.NewProc("MultiByteToWideChar")
)

const (
	cpACP = 0 // Windows active ANSI code page (e.g. CP936 GBK on Chinese Windows)
)

// ShareACLStatus describes the current NTFS permission isolation state of a host directory.
type ShareACLStatus struct {
	Path               string `json:"path"`
	Exists             bool   `json:"exists"`
	Mode               string `json:"mode"` // "strict" | "admin_only" | "host_readonly" | "standard" | "missing"
	Isolated           bool   `json:"isolated"`
	ProtectedDangerous bool   `json:"protected_dangerous"`
	DangerReason       string `json:"danger_reason,omitempty"`
	Summary            string `json:"summary"`
	RawOutput          string `json:"raw_output"`
}

func icaclsPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "icacls.exe")
}

// decodeWindowsANSI converts Windows console/ANSI output (such as GBK CP936 from icacls.exe) cleanly to UTF-8.
func decodeWindowsANSI(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	n, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
		0,
		0,
	)
	if n == 0 {
		return string(b)
	}
	wbuf := make([]uint16, n)
	r, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
		uintptr(unsafe.Pointer(&wbuf[0])),
		n,
	)
	if r == 0 {
		return string(b)
	}
	return string(utf16.Decode(wbuf[:r]))
}

func runIcacls(args ...string) (string, error) {
	cmd := exec.Command(icaclsPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(decodeWindowsANSI(out)), err
}

// ValidateACLSafety blocks applying NTFS isolation to critical OS directories, drive roots, or C:\Users root.
func ValidateACLSafety(hostPath string) (dangerous bool, reason string) {
	abs, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return true, "路径无效"
	}
	low := strings.ToLower(strings.TrimRight(abs, `\`))
	if len(low) <= 2 && strings.HasSuffix(low, ":") {
		return true, "禁止对磁盘根目录执行 NTFS 权限修改"
	}

	sysRoot := strings.ToLower(strings.TrimRight(os.Getenv("SystemRoot"), `\`))
	if sysRoot == "" {
		sysRoot = `c:\windows`
	}
	if low == sysRoot || strings.HasPrefix(low, sysRoot+`\`) {
		return true, "禁止对 Windows 系统目录执行 NTFS 权限修改"
	}

	exactBlocked := []string{
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles(x86)"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramData"), `\`)),
		`c:\users`,
	}
	for _, b := range exactBlocked {
		if b != "" && low == b {
			return true, "禁止对系统关键目录执行 NTFS 权限修改"
		}
	}
	return false, ""
}

// InspectShareACL reads current NTFS ACE entries using native icacls.exe in read-only mode.
func InspectShareACL(hostPath string) ShareACLStatus {
	abs, _ := filepath.Abs(filepath.Clean(hostPath))
	danger, reason := ValidateACLSafety(abs)
	st := ShareACLStatus{
		Path:               abs,
		Mode:               "missing",
		ProtectedDangerous: danger,
		DangerReason:       reason,
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		st.Summary = "目录不存在"
		return st
	}
	st.Exists = true

	out, err := runIcacls(abs)
	st.RawOutput = out
	if err != nil {
		st.Mode = "standard"
		st.Summary = "读取 ACL 失败: " + err.Error()
		return st
	}

	low := strings.ToLower(out)
	hasUsers := strings.Contains(low, `builtin\users`) ||
		strings.Contains(low, `authenticated users`) ||
		strings.Contains(low, `everyone`) ||
		strings.Contains(low, `nt authority\authenticated users`)
	hasAdmins := strings.Contains(low, `builtin\administrators`)
	hasInherited := strings.Contains(low, `(i)`)
	hasReadOnlyUsers := strings.Contains(low, `builtin\users:(oi)(ci)(rx)`) || strings.Contains(low, `builtin\users:(oi)(ci)(r)`)

	switch {
	case !hasInherited && !hasUsers && !hasAdmins:
		st.Mode = "strict"
		st.Isolated = true
		st.Summary = "严格防绕过隔离（仅 SYSTEM / LanDrive 服务端可读写）"
	case !hasInherited && hasReadOnlyUsers:
		st.Mode = "host_readonly"
		st.Isolated = true
		st.Summary = "宿主机只读保护（SYSTEM 可读写，本机普通用户与管理员仅只读）"
	case !hasInherited && !hasUsers && hasAdmins:
		st.Mode = "admin_only"
		st.Isolated = true
		st.Summary = "管理员隔离（仅 SYSTEM 与 Administrators 可读写）"
	default:
		st.Mode = "standard"
		st.Isolated = false
		st.Summary = "标准 NTFS 权限（宿主机本机可直接读写原文件夹）"
	}
	return st
}

// ApplyShareACLMode applies a manual admin-requested NTFS permission policy on hostPath directly on the host machine.
// Supported actions: "strict", "admin_only" (alias "lock"), "host_readonly", "restore".
func ApplyShareACLMode(hostPath, action string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return "", err
	}
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "lock" {
		act = "admin_only"
	}
	if act != "restore" {
		if danger, reason := ValidateACLSafety(abs); danger {
			return "", fmt.Errorf("%s", reason)
		}
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", fmt.Errorf("宿主机目录不存在: %s", abs)
	}

	var steps [][]string
	switch act {
	case "strict":
		// Remove all inherited & non-SYSTEM ACEs so host processes cannot bypass LanDrive file locks.
		// Because landrive-server runs as LocalSystem (*S-1-5-18), it always retains full control and can restore anytime.
		steps = [][]string{
			{abs, "/inheritance:r", "/T", "/C"},
			{abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "/T", "/C"},
			{abs, "/remove:g", "*S-1-5-32-544", "*S-1-5-32-545", "*S-1-5-11", "*S-1-1-0", "/T", "/C"},
		}
	case "admin_only":
		steps = [][]string{
			{abs, "/inheritance:r", "/T", "/C"},
			{abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C"},
			{abs, "/remove:g", "*S-1-5-32-545", "*S-1-5-11", "*S-1-1-0", "/T", "/C"},
		}
	case "host_readonly":
		steps = [][]string{
			{abs, "/inheritance:r", "/T", "/C"},
			{abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)RX", "*S-1-5-32-545:(OI)(CI)RX", "/T", "/C"},
			{abs, "/remove:g", "*S-1-5-11", "*S-1-1-0", "/T", "/C"},
		}
	case "restore":
		steps = [][]string{
			{abs, "/inheritance:e", "/T", "/C"},
			{abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)M", "*S-1-5-11:(OI)(CI)M", "/T", "/C"},
		}
	default:
		return "", fmt.Errorf("不支持的 NTFS 权限策略: %s", action)
	}

	var logs []string
	for _, args := range steps {
		out, err := runIcacls(args...)
		if out != "" {
			logs = append(logs, out)
		}
		if err != nil {
			return strings.Join(logs, "\n"), fmt.Errorf("icacls 执行失败: %v (%s)", err, out)
		}
	}
	return strings.Join(logs, "\n"), nil
}

// LockShareACL keeps backward compatibility as admin_only isolation.
func LockShareACL(hostPath string) (string, error) {
	return ApplyShareACLMode(hostPath, "admin_only")
}

// RestoreShareACL restores standard NTFS inheritance and Users/Authenticated Users modify permissions.
func RestoreShareACL(hostPath string) (string, error) {
	return ApplyShareACLMode(hostPath, "restore")
}
