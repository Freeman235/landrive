//go:build windows

package winfs

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32ACL           = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar  = modKernel32ACL.NewProc("MultiByteToWideChar")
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

func takeownPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "takeown.exe")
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

func runIcaclsWithTimeout(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, icaclsPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(decodeWindowsANSI(out)), fmt.Errorf("icacls 执行超时 (%v)", timeout)
	}
	return strings.TrimSpace(decodeWindowsANSI(out)), err
}

func runIcacls(args ...string) (string, error) {
	return runIcaclsWithTimeout(180*time.Second, args...)
}

func runTakeown(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, takeownPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(decodeWindowsANSI(out)), fmt.Errorf("takeown 执行超时 (180s)")
	}
	return strings.TrimSpace(decodeWindowsANSI(out)), err
}

func dirHasEntries(abs string) bool {
	entries, err := os.ReadDir(abs)
	if err != nil {
		// If directory cannot be read yet (e.g. broken ACL), return true so reset still runs after rescue.
		return true
	}
	return len(entries) > 0
}

// rescueBrokenACLTree recovers directories whose DACLs were previously stripped (empty DACL / Access Denied even for SYSTEM)
// using takeown (/A /R /D Y) followed by explicit SYSTEM + Administrators grants.
func rescueBrokenACLTree(abs string) []string {
	var logs []string
	if out, _ := runTakeown("/F", abs, "/A", "/R", "/D", "Y"); out != "" {
		logs = append(logs, out)
	}
	if out, _ := runIcacls(abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C", "/Q"); out != "" {
		logs = append(logs, out)
	}
	return logs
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

	sysPrefixBlocked := []string{
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles(x86)"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramData"), `\`)),
	}
	for _, b := range sysPrefixBlocked {
		if b != "" && (low == b || strings.HasPrefix(low, b+`\`)) {
			return true, "禁止对系统程序或 ProgramData 目录执行 NTFS 权限修改"
		}
	}

	usersRoots := []string{`c:\users`}
	if up := strings.TrimRight(os.Getenv("USERPROFILE"), `\`); up != "" {
		parent := strings.ToLower(strings.TrimRight(filepath.Dir(up), `\`))
		if parent != "" && parent != `c:\users` {
			usersRoots = append(usersRoots, parent)
		}
	}
	for _, ur := range usersRoots {
		if low == ur {
			return true, "禁止对用户根目录执行 NTFS 权限修改"
		}
		if strings.HasPrefix(low, ur+`\`) {
			rel := strings.TrimPrefix(low, ur+`\`)
			if rel != "" && !strings.Contains(rel, `\`) {
				return true, "禁止对用户主目录根路径执行 NTFS 权限修改，请选择具体子目录"
			}
		}
	}

	// Protect LanDrive Server's own install directory and ProgramData directory (PostgreSQL / TLS key).
	prefixBlocked := []string{}
	if pd := strings.TrimRight(os.Getenv("ProgramData"), `\`); pd != "" {
		prefixBlocked = append(prefixBlocked, strings.ToLower(filepath.Join(pd, "LanDrive Server")))
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := strings.ToLower(strings.TrimRight(filepath.Dir(exe), `\`))
		if exeDir != "" && strings.Contains(exeDir, "landrive") {
			prefixBlocked = append(prefixBlocked, exeDir)
		}
	}
	for _, p := range prefixBlocked {
		if p != "" && (low == p || strings.HasPrefix(low, p+`\`)) {
			return true, "禁止对 LanDrive 服务端程序或数据目录执行 NTFS 权限修改"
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

	out, err := runIcaclsWithTimeout(15*time.Second, abs)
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
	if info, err := os.Stat(abs); err != nil {
		if act == "restore" && os.IsPermission(err) {
			// Directory exists but even Stat was denied due to broken ACL; proceed to takeown rescue.
		} else {
			return "", fmt.Errorf("宿主机目录不存在或无法访问: %s (%v)", abs, err)
		}
	} else if !info.IsDir() {
		return "", fmt.Errorf("目标路径不是目录: %s", abs)
	}

	var rootArgs []string
	switch act {
	case "strict":
		// Atomic single-call root update: disable inheritance AND grant SYSTEM Full Control simultaneously
		// so SYSTEM never loses access even for a millisecond, then reset children to cleanly inherit from root.
		rootArgs = []string{abs, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F"}
	case "admin_only":
		rootArgs = []string{abs, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"}
	case "host_readonly":
		rootArgs = []string{abs, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)RX", "*S-1-5-32-545:(OI)(CI)RX"}
	case "restore":
		// Self-healing restore: always reclaim ownership & SYSTEM/Admins access first so even empty-DACL trees recover cleanly.
		var logs []string
		logs = append(logs, rescueBrokenACLTree(abs)...)
		if out, err := runIcacls(abs, "/inheritance:e"); err != nil {
			if out != "" {
				logs = append(logs, out)
			}
			return strings.Join(logs, "\n"), fmt.Errorf("icacls 启用继承失败: %v (%s)", err, out)
		} else if out != "" {
			logs = append(logs, out)
		}
		if out, err := runIcacls(abs, "/reset", "/T", "/C", "/Q"); err != nil {
			if out != "" {
				logs = append(logs, out)
			}
			return strings.Join(logs, "\n"), fmt.Errorf("icacls 重置继承权限失败: %v (%s)", err, out)
		} else if out != "" {
			logs = append(logs, out)
		}
		return strings.Join(logs, "\n"), nil
	default:
		return "", fmt.Errorf("不支持的 NTFS 权限策略: %s", action)
	}

	var logs []string
	applyIsolation := func() error {
		out, err := runIcacls(rootArgs...)
		if out != "" {
			logs = append(logs, out)
		}
		if err != nil {
			return err
		}
		if dirHasEntries(abs) {
			childGlob := filepath.Join(abs, "*")
			out2, err2 := runIcacls(childGlob, "/reset", "/T", "/C", "/Q")
			if out2 != "" {
				logs = append(logs, out2)
			}
			if err2 != nil {
				return err2
			}
		}
		return nil
	}

	if err := applyIsolation(); err != nil {
		// Auto-rescue if any subfolder had a previously broken ACL, then retry once.
		logs = append(logs, rescueBrokenACLTree(abs)...)
		if err2 := applyIsolation(); err2 != nil {
			return strings.Join(logs, "\n"), fmt.Errorf("icacls 执行失败: %v", err2)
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
