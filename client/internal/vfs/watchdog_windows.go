//go:build windows

package vfs

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
)

var (
	modIphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIphlpapi.NewProc("IcmpSendEcho")
)

const (
	watchdogInterval = 8 * time.Second
)

// extractDriveEndpoint parses the target (host, port) for any supported protocol so the watchdog
// can perform fast ICMP ping & TCP port reachability probes without spinning up a full mount.
func extractDriveEndpoint(drv *config.DriveConfig) (host string, port int) {
	if drv == nil {
		return "", 0
	}
	switch drv.Protocol {
	case config.ProtoLanDrive:
		raw := strings.TrimSpace(drv.ServerAddr)
		if raw != "" {
			if h, pStr, err := net.SplitHostPort(raw); err == nil {
				p, _ := strconv.Atoi(pStr)
				if p <= 0 {
					p = 9443
				}
				return strings.TrimSpace(h), p
			}
			return raw, 9443
		}
		p := drv.Port
		if p <= 0 {
			p = 9443
		}
		return strings.TrimSpace(drv.Host), p

	case config.ProtoSMB:
		p := drv.Port
		if p <= 0 {
			p = 445
		}
		return strings.TrimSpace(drv.Host), p

	case config.ProtoSFTP:
		p := drv.Port
		if p <= 0 {
			p = 22
		}
		return strings.TrimSpace(drv.Host), p

	case config.ProtoWebDAV:
		rawURL := strings.TrimSpace(drv.BaseURL)
		if rawURL == "" {
			return "", 0
		}
		if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
			rawURL = "http://" + rawURL
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", 0
		}
		h := strings.TrimSpace(u.Hostname())
		p := 80
		if strings.EqualFold(u.Scheme, "https") {
			p = 443
		}
		if ps := u.Port(); ps != "" {
			if parsed, err := strconv.Atoi(ps); err == nil && parsed > 0 {
				p = parsed
			}
		}
		return h, p
	}
	return strings.TrimSpace(drv.Host), drv.Port
}

// pingHostICMP uses Windows native iphlpapi.dll IcmpSendEcho (no console popup, no admin rights required, Win7+ compatible).
func pingHostICMP(host string, timeout time.Duration) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" {
		return true
	}

	var ip4 net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ip4 = parsed.To4()
	} else if addrs, err := net.LookupIP(host); err == nil {
		for _, a := range addrs {
			if v4 := a.To4(); v4 != nil {
				ip4 = v4
				break
			}
		}
	}
	if ip4 == nil {
		return false
	}

	// Windows IcmpSendEcho takes IPv4 address in network byte order (uint32 little-endian representation of bytes).
	destAddr := binary.LittleEndian.Uint32(ip4)

	hIcmp, _, _ := procIcmpCreateFile.Call()
	if hIcmp == 0 || hIcmp == ^uintptr(0) {
		return false
	}
	defer procIcmpCloseHandle.Call(hIcmp)

	payload := []byte("LanDriveWatchdog")
	// Reply buffer must fit ICMP_ECHO_REPLY (28 bytes on x86 / 40 bytes on x64) + payload + 8 bytes error info.
	replyBuf := make([]byte, 128+len(payload))
	timeoutMs := uint32(timeout.Milliseconds())
	if timeoutMs < 200 {
		timeoutMs = 200
	}

	ret, _, _ := procIcmpSendEcho.Call(
		hIcmp,
		uintptr(destAddr),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	if ret == 0 {
		return false
	}
	// On both 32-bit and 64-bit Windows, ICMP_ECHO_REPLY starts with Address (uint32) followed by Status (uint32).
	// IP_SUCCESS == 0.
	status := binary.LittleEndian.Uint32(replyBuf[4:8])
	return status == 0
}

func probeTCPPort(host string, port int, timeout time.Duration) bool {
	host = strings.TrimSpace(host)
	if host == "" || port <= 0 {
		return false
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// probeDriveReachable checks whether the configured mount target is reachable via TCP service port and/or ICMP ping.
// Checking TCP first handles hosts whose firewall blocks ICMP, while ICMP distinguishes "host online, service starting"
// from "network offline".
func probeDriveReachable(drv *config.DriveConfig) (serviceReady bool, hostAlive bool, endpoint string) {
	host, port := extractDriveEndpoint(drv)
	if host == "" {
		return false, false, ""
	}
	if port > 0 {
		endpoint = net.JoinHostPort(host, strconv.Itoa(port))
		if probeTCPPort(host, port, 1800*time.Millisecond) {
			return true, true, endpoint
		}
	} else {
		endpoint = host
	}
	if pingHostICMP(host, 1200*time.Millisecond) {
		return false, true, endpoint
	}
	return false, false, endpoint
}

// isPermanentAuthOrCertError identifies configuration/credential/certificate errors where blind auto-remount
// should pause until the user fixes the drive settings or clicks Connect manually.
func isPermanentAuthOrCertError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{
		"untrusted", "fingerprint mismatch", "auth rejected", "认证失败",
		"权限", "未找到有效的", "请至少选择", "请填写", "不支持的协议",
		"certificate", "access denied", "unauthorized", "http 401", "http 403",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}

func checkDriveLetterAccessible(driveLetter string, timeout time.Duration) bool {
	root := config.NormalizeDriveLetter(driveLetter) + `\`
	done := make(chan bool, 1)
	go func() {
		_, err := os.Stat(root)
		done <- (err == nil)
	}()
	select {
	case ok := <-done:
		return ok
	case <-time.After(timeout):
		return false
	}
}

func (m *DriveManager) watchdogLoop() {
	ticker := time.NewTicker(watchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopWatchdogCh:
			return
		case <-ticker.C:
			m.watchdogTick()
		}
	}
}

func (m *DriveManager) watchdogTick() {
	_, _, _, _, _, _, _, _, watchdogEnabled := m.cfg.GetOptions()
	if !watchdogEnabled {
		return
	}

	drives := m.cfg.ListDrives()
	for _, drv := range drives {
		dCopy := drv
		m.mu.Lock()
		e, exists := m.entries[dCopy.ID]
		if !exists || !e.desiredConnected || e.watchdogPaused || e.connecting {
			m.mu.Unlock()
			continue
		}
		connected := e.connected
		reconnecting := e.reconnecting
		letter := e.driveLetter
		fsImpl := e.fsImpl
		unhealthy := e.unhealthyCount
		m.mu.Unlock()

		// Case 1: Drive should be mounted (desiredConnected), currently NOT mounted -> probe & auto-remount once reachable.
		if !connected {
			serviceReady, hostAlive, endpoint := probeDriveReachable(&dCopy)
			if serviceReady {
				applog.Info("WATCHDOG", dCopy.ID, "守护程序检测到目标 %s 已恢复连通，正在自动重新挂载「%s」(%s)...", endpoint, dCopy.Name, dCopy.DriveLetter)
				go func(id string) {
					_ = m.Connect(id)
				}(dCopy.ID)
				continue
			}
			newStatus := "网络断开，守护等待连通..."
			if hostAlive {
				newStatus = "目标已 ping 通，等待服务就绪..."
			}
			m.mu.Lock()
			if cur, ok := m.entries[dCopy.ID]; ok && !cur.connected && !cur.connecting && cur.desiredConnected {
				changed := cur.statusText != newStatus || !cur.watchdogWaiting
				cur.statusText = newStatus
				cur.watchdogWaiting = true
				m.mu.Unlock()
				if changed {
					m.emitChanged()
				}
			} else {
				m.mu.Unlock()
			}
			continue
		}

		// Case 2: Drive is marked connected -> verify both Windows drive letter & protocol backend health.
		driveOK := checkDriveLetterAccessible(letter, 3*time.Second)
		var backendErr error
		if driveOK && fsImpl != nil {
			backendErr = fsImpl.HealthCheck()
		}

		if driveOK && backendErr == nil {
			if unhealthy > 0 {
				m.mu.Lock()
				if cur, ok := m.entries[dCopy.ID]; ok {
					cur.unhealthyCount = 0
				}
				m.mu.Unlock()
			}
			continue
		}

		// If LanDrive's own reconnect loop is actively running and the drive letter is still mounted, give it 2 ticks first.
		m.mu.Lock()
		if cur, ok := m.entries[dCopy.ID]; ok && cur.connected {
			cur.unhealthyCount++
			unhealthy = cur.unhealthyCount
		}
		m.mu.Unlock()

		threshold := 2
		if !driveOK {
			threshold = 1 // Drive letter vanished or completely inaccessible -> recover immediately
		} else if reconnecting {
			threshold = 3 // Give built-in session reconnect ~24s before forcing full remount
		}
		if unhealthy < threshold {
			continue
		}

		reason := "盘符不可访问"
		if driveOK && backendErr != nil {
			reason = fmt.Sprintf("连接健康检查失败: %v", backendErr)
		}
		serviceReady, hostAlive, endpoint := probeDriveReachable(&dCopy)
		if serviceReady {
			applog.Warn("WATCHDOG", dCopy.ID, "守护程序检测到「%s」(%s) 挂载失效（%s），目标 %s 可连通，正在自动重新挂载...", dCopy.Name, letter, reason, endpoint)
			m.teardownBrokenMount(dCopy.ID, "挂载失效，正在自动重连...")
			go func(id string) {
				time.Sleep(400 * time.Millisecond)
				_ = m.Connect(id)
			}(dCopy.ID)
		} else {
			waitText := "网络断开，守护等待连通..."
			if hostAlive {
				waitText = "目标已 ping 通，等待服务就绪..."
			}
			applog.Warn("WATCHDOG", dCopy.ID, "守护程序检测到「%s」(%s) 断网或挂载失效（%s），已清理失效盘符并等待 %s 恢复连通", dCopy.Name, letter, reason, endpoint)
			m.teardownBrokenMount(dCopy.ID, waitText)
		}
	}
}

// teardownBrokenMount unmounts a dead/unhealthy WinFsp mount while keeping desiredConnected=true so Watchdog will remount it.
func (m *DriveManager) teardownBrokenMount(driveID, statusText string) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	if !ok || !e.desiredConnected {
		m.mu.Unlock()
		return
	}
	if e.reconnecting && e.stopReconnCh != nil {
		close(e.stopReconnCh)
		e.stopReconnCh = nil
		e.reconnecting = false
	}
	host := e.host
	fsImpl := e.fsImpl
	letter := e.driveLetter
	wasConnected := e.connected
	e.host = nil
	e.fsImpl = nil
	e.ldFS = nil
	e.ldSess = nil
	e.connected = false
	e.connecting = false
	e.unhealthyCount = 0
	e.watchdogWaiting = true
	e.statusText = statusText
	uploader := m.uploader
	m.mu.Unlock()

	if uploader != nil {
		uploader.CancelAllForDrive(driveID)
	}
	if host != nil && wasConnected {
		_ = host.Unmount()
		NotifyExplorerDriveRemoved(letter)
	}
	if fsImpl != nil {
		fsImpl.CloseBackend()
	}
	m.emitChanged()
}

func (m *DriveManager) handleUnexpectedMountExit(driveID string, expectedEntry *mountedEntry) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	if !ok || e != expectedEntry || !e.connected {
		m.mu.Unlock()
		return // Normal user Disconnect already cleared e.connected
	}
	if e.reconnecting && e.stopReconnCh != nil {
		close(e.stopReconnCh)
		e.stopReconnCh = nil
		e.reconnecting = false
	}
	fsImpl := e.fsImpl
	letter := e.driveLetter
	e.host = nil
	e.fsImpl = nil
	e.ldFS = nil
	e.ldSess = nil
	e.connected = false
	e.connecting = false
	e.unhealthyCount = 0
	e.watchdogWaiting = e.desiredConnected
	if e.desiredConnected {
		e.statusText = "挂载意外失效，守护等待恢复..."
	} else {
		e.statusText = "未连接"
	}
	uploader := m.uploader
	m.mu.Unlock()

	if uploader != nil {
		uploader.CancelAllForDrive(driveID)
	}
	NotifyExplorerDriveRemoved(letter)
	if fsImpl != nil {
		fsImpl.CloseBackend()
	}
	applog.Warn("WATCHDOG", driveID, "检测到盘符 %s 的 WinFsp 挂载意外退出，守护程序将在目标地址可连通时自动重新挂载", letter)
	m.emitChanged()
}
