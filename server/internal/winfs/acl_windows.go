//go:build windows

package winfs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// ShareACLStatus describes the current NTFS permission isolation state of a host share directory.
type ShareACLStatus struct {
	Path              string `json:"path"`
	Exists            bool   `json:"exists"`
	Isolated          bool   `json:"isolated"`
	ProtectedDangerous bool  `json:"protected_dangerous"`
	DangerReason      string `json:"danger_reason,omitempty"`
	Summary           string `json:"summary"`
	RawOutput         string `json:"raw_output"`
}

func icaclsPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "icacls.exe")
}

func runIcacls(args ...string) (string, error) {
	cmd := exec.Command(icaclsPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ValidateACLSafety blocks applying NTFS isolation to critical OS directories, drive roots, or user profile/desktop roots.
func ValidateACLSafety(hostPath string) (dangerous bool, reason string) {
	abs, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return true, "路径无效"
	}
	low := strings.ToLower(strings.TrimRight(abs, `\`))
	if len(low) <= 2 && strings.HasSuffix(low, ":") {
		return true, "禁止对磁盘根目录执行 NTFS 权限隔离"
	}

	blocked := []string{
		strings.ToLower(strings.TrimRight(os.Getenv("SystemRoot"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramFiles(x86)"), `\`)),
		strings.ToLower(strings.TrimRight(os.Getenv("ProgramData"), `\`)),
		`c:\users`,
	}
	for _, b := range blocked {
		if b == "" {
			continue
		}
		if low == b || strings.HasPrefix(low, b+`\`) && (b == `c:\windows` || b == strings.ToLower(strings.TrimRight(os.Getenv("SystemRoot"), `\`))) {
			return true, "禁止对系统关键目录执行 NTFS 权限隔离"
		}
	}
	if strings.HasSuffix(low, `\desktop`) || strings.HasSuffix(low, `\documents`) {
		return true, "检测到桌面/文档等系统个人目录，不建议对其执行 NTFS 隔离（请改用独立专用共享文件夹）"
	}
	return false, ""
}

// InspectShareACL reads current NTFS ACE entries using native icacls.exe in read-only mode.
func InspectShareACL(hostPath string) ShareACLStatus {
	abs, _ := filepath.Abs(filepath.Clean(hostPath))
	danger, reason := ValidateACLSafety(abs)
	st := ShareACLStatus{
		Path:               abs,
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
		st.Summary = "读取 ACL 失败: " + err.Error()
		return st
	}

	low := strings.ToLower(out)
	hasUsers := strings.Contains(low, `builtin\users`) ||
		strings.Contains(low, `authenticated users`) ||
		strings.Contains(low, `everyone`) ||
		strings.Contains(low, `nt authority\authenticated users`)
	hasInherited := strings.Contains(low, `(i)`)

	if !hasUsers && !hasInherited {
		st.Isolated = true
		st.Summary = "已启用防绕过隔离（仅 SYSTEM 与 Administrators 可读写）"
	} else {
		st.Isolated = false
		st.Summary = "标准共享权限（宿主机普通用户可直接访问原目录）"
	}
	return st
}

// LockShareACL manually isolates a share directory to SYSTEM + Administrators only (never auto-invoked, CR-01 compliant).
// Uses well-known SIDs (*S-1-5-18 SYSTEM, *S-1-5-32-544 Administrators, *S-1-5-32-545 Users, *S-1-5-11 Authenticated Users, *S-1-1-0 Everyone)
// so it works identically on both Chinese and English Windows systems.
func LockShareACL(hostPath string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return "", err
	}
	if danger, reason := ValidateACLSafety(abs); danger {
		return "", fmt.Errorf("%s", reason)
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", fmt.Errorf("宿主机目录不存在: %s", abs)
	}

	steps := [][]string{
		{abs, "/inheritance:r", "/T", "/C"},
		{abs, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C"},
		{abs, "/remove:g", "*S-1-5-32-545", "*S-1-5-11", "*S-1-1-0", "/T", "/C"},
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

// RestoreShareACL restores standard NTFS inheritance and Users/Authenticated Users modify permissions.
func RestoreShareACL(hostPath string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", fmt.Errorf("宿主机目录不存在: %s", abs)
	}

	steps := [][]string{
		{abs, "/inheritance:e", "/T", "/C"},
		{abs, "/grant", "*S-1-5-32-545:(OI)(CI)M", "*S-1-5-11:(OI)(CI)M", "/T", "/C"},
	}
	var logs []string
	for _, args := range steps {
		out, err := runIcacls(args...)
		if out != "" {
			logs = append(logs, out)
		}
		if err != nil {
			return strings.Join(logs, "\n"), fmt.Errorf("icacls 恢复失败: %v (%s)", err, out)
		}
	}
	return strings.Join(logs, "\n"), nil
}
