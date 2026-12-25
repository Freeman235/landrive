//go:build windows

package vfs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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
	"landrive/client/internal/transport"
)

var (
	modIphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIphlpapi.NewProc("IcmpSendEcho")
)

const (
	watchdogInterval         = 8 * time.Second
	watchdogDriveStatTimeout = 12 * time.Second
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
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
			for _, a := range addrs {
				if v4 := a.IP.To4(); v4 != nil {
					ip4 = v4
					break
				}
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

// isTransientNetworkError detects temporary network, socket, or timeout errors that can occur
// during connection drops or WiFi/LAN recovery (including during SMB/SSH/TLS handshakes).
func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{
		"connection error", "read tcp", "write tcp", "dial tcp",
		"wsarecv", "wsasend", "connectex", "i/o timeout", "timed out",
		"connection reset", "reset by peer", "forcibly closed", "broken pipe",
		"closed network connection", "connection refused", "connection aborted",
		"network is unreachable", "host is unreachable", "no route to host",
		"unreachable network", "unreachable host", "eof",
		"network name is no longer available", "semaphore timeout",
		"握手连接中断",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}

// isPermanentAuthOrCertError identifies genuine configuration/credential/certificate errors where blind auto-remount
// should pause until the user fixes the drive settings or clicks Connect manually.
// Transient network/socket errors (even if wrapped with a generic "认证失败" prefix during handshake) NEVER pause watchdog.
func isPermanentAuthOrCertError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, transport.ErrUntrustedCert) || errors.Is(err, transport.ErrFingerprintMismatch) {
		return true
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "untrusted") || strings.Contains(msg, "fingerprint mismatch") {
		return true
	}
	if isTransientNetworkError(err) {
		return false
	}
	for _, kw := range []string{
		"auth rejected", "logon failure", "attempted logon is invalid",
		"wrong password", "bad username", "unable to authenticate",
		"authentication failed", "认证失败", "permission denied",
		"access denied", "access is denied", "status_access_denied",
		"unauthorized", "http 401", "http 403",
		"权限", "未找到有效的", "请至少选择", "请填写", "不支持的协议",
		"地址格式无效", "读取私钥文件失败", "解析 ssh 私钥失败", "certificate",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}

func checkBackendHealth(fsImpl MountBackend, timeout time.Duration) error {
	if fsImpl == nil {
		return nil
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- fsImpl.HealthCheck()
	}()
	select {
	case err := <-errCh:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("连接健康检查超时 (%v)", timeout)
	}
}

type driveAccessState int

const (
	driveAccessOK driveAccessState = iota
	driveAccessTimeout
	driveAccessUnavailable
)

func checkDriveLetterState(driveLetter string, timeout time.Duration) (driveAccessState, bool, string) {
	if !IsDriveLetterInUse(driveLetter) {
		return driveAccessUnavailable, false, "盘符已丢失"
	}
	root := config.NormalizeDriveLetter(driveLetter) + `\`
	type statRes struct {
		err error
	}
	done := make(chan statRes, 1)
	go func() {
		_, err := os.Stat(root)
		done <- statRes{err: err}
	}()
	select {
	case res := <-done:
		if res.err == nil {
			return driveAccessOK, true, ""
		}
		exists := IsDriveLetterInUse(driveLetter)
		return driveAccessUnavailable, exists, fmt.Sprintf("盘符不可访问: %v", res.err)
	case <-time.After(timeout):
		return driveAccessTimeout, IsDriveLetterInUse(driveLetter), fmt.Sprintf("盘符访问超时 (%v)", timeout)
	}
}

func watchdogFailureThreshold(driveState driveAccessState, driveExists bool, reconnecting bool) int {
	if driveState == driveAccessUnavailable && !driveExists {
		// Drive letter genuinely vanished from Windows -> recover immediately.
		return 1
	}
	if driveState == driveAccessOK && reconnecting {
		// Give built-in session reconnect ~24s before forcing full remount.
		return 3
	}
	// For single-tick MUP/IO timeouts or transient errors while drive letter still exists,
	// require 2 consecutive unhealthy ticks (~16-22s) to avoid false-positive teardown.
	return 2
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
		if !exists || !e.desiredConnected || e.watchdogPaused || e.connecting || e.watchdogChecking {
			m.mu.Unlock()
			continue
		}
		e.watchdogChecking = true
		entryPtr := e
		m.mu.Unlock()

		go m.watchdogCheckDrive(dCopy, entryPtr)
	}
}

func (m *DriveManager) watchdogCheckDrive(dCopy config.DriveConfig, entryPtr *mountedEntry) {
	defer func() {
		m.mu.Lock()
		entryPtr.watchdogChecking = false
		m.mu.Unlock()
	}()

	m.mu.Lock()
	cur, ok := m.entries[dCopy.ID]
	if !ok || cur != entryPtr || !cur.desiredConnected || cur.watchdogPaused || cur.connecting {
		m.mu.Unlock()
		return
	}
	connected := cur.connected
	reconnecting := cur.reconnecting
	letter := cur.driveLetter
	fsImpl := cur.fsImpl
	unhealthy := cur.unhealthyCount
	m.mu.Unlock()

	// Case 1: Drive should be mounted (desiredConnected), currently NOT mounted -> probe & auto-remount once reachable.
	if !connected {
		serviceReady, hostAlive, endpoint := probeDriveReachable(&dCopy)
		if dCopy.Protocol == config.ProtoSMB {
			setSMBUncHostOffline(dCopy.Host, !serviceReady)
		}
		if serviceReady {
			applog.Info("WATCHDOG", dCopy.ID, "守护程序检测到目标 %s 已恢复连通，正在自动重新挂载「%s」(%s)...", endpoint, dCopy.Name, dCopy.DriveLetter)
			m.connectFromWatchdog(dCopy.ID, entryPtr)
			return
		}
		newStatus := "网络断开，守护等待连通..."
		if hostAlive {
			newStatus = "目标已 ping 通，等待服务就绪..."
		}
		m.mu.Lock()
		if cur, ok := m.entries[dCopy.ID]; ok && cur == entryPtr && !cur.connected && !cur.connecting && cur.desiredConnected {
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
		return
	}

	// Case 2: Drive is marked connected -> verify both Windows drive letter & protocol backend health.
	driveState, driveExists, driveDetail := checkDriveLetterState(letter, watchdogDriveStatTimeout)
	var backendErr error
	if (driveState == driveAccessOK || driveState == driveAccessTimeout) && fsImpl != nil {
		backendErr = checkBackendHealth(fsImpl, 6*time.Second)
	}

	if driveState == driveAccessOK && backendErr == nil {
		if unhealthy > 0 {
			m.mu.Lock()
			if cur, ok := m.entries[dCopy.ID]; ok && cur == entryPtr {
				cur.unhealthyCount = 0
			}
			m.mu.Unlock()
		}
		return
	}

	m.mu.Lock()
	if cur, ok := m.entries[dCopy.ID]; ok && cur == entryPtr && cur.connected {
		cur.unhealthyCount++
		unhealthy = cur.unhealthyCount
	} else {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	threshold := watchdogFailureThreshold(driveState, driveExists, reconnecting)
	if unhealthy < threshold {
		// Silently wait for next tick so routine 15-minute Windows MUP prefix refreshes don't spam INFO logs.
		return
	}

	reason := driveDetail
	if reason == "" {
		reason = "盘符不可访问"
	}
	if driveState == driveAccessOK && backendErr != nil {
		reason = fmt.Sprintf("连接健康检查失败: %v", backendErr)
	} else if driveState == driveAccessTimeout && backendErr != nil {
		reason = fmt.Sprintf("%s 且后端检查失败: %v", driveDetail, backendErr)
	}
	serviceReady, hostAlive, endpoint := probeDriveReachable(&dCopy)
	if serviceReady {
		applog.Warn("WATCHDOG", dCopy.ID, "守护程序检测到「%s」(%s) 挂载失效（%s），目标 %s 可连通，正在自动重新挂载...", dCopy.Name, letter, reason, endpoint)
		m.teardownBrokenMount(dCopy.ID, entryPtr, "挂载失效，正在自动重连...")
		time.Sleep(300 * time.Millisecond)
		m.connectFromWatchdog(dCopy.ID, entryPtr)
	} else {
		waitText := "网络断开，守护等待连通..."
		if hostAlive {
			waitText = "目标已 ping 通，等待服务就绪..."
		}
		applog.Warn("WATCHDOG", dCopy.ID, "守护程序检测到「%s」(%s) 断网或挂载失效（%s），已清理失效盘符并等待 %s 恢复连通", dCopy.Name, letter, reason, endpoint)
		m.teardownBrokenMount(dCopy.ID, entryPtr, waitText)
	}
}

func (m *DriveManager) connectFromWatchdog(driveID string, expectedEntry *mountedEntry) {
	m.mu.Lock()
	cur, ok := m.entries[driveID]
	if !ok || cur != expectedEntry || !cur.desiredConnected || cur.watchdogPaused || cur.connected || cur.connecting {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	_ = m.Connect(driveID)
}

// teardownBrokenMount unmounts a dead/unhealthy WinFsp mount while keeping desiredConnected=true so Watchdog will remount it.
func (m *DriveManager) teardownBrokenMount(driveID string, expectedEntry *mountedEntry, statusText string) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	if !ok || (expectedEntry != nil && e != expectedEntry) || !e.desiredConnected {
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
	mirroredTarget := e.mirroredTarget
	wasConnected := e.connected
	e.host = nil
	e.mirroredTarget = ""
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
		RemoveMirroredUserDrive(letter, mirroredTarget)
		NotifyExplorerDriveRemoved(letter)
	} else if mirroredTarget != "" {
		RemoveMirroredUserDrive(letter, mirroredTarget)
	}
	if fsImpl != nil {
		fsImpl.CloseBackend()
	}
	if wasConnected && letter != "" {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !IsDriveLetterInUse(letter) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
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
	mirroredTarget := e.mirroredTarget
	e.host = nil
	e.mirroredTarget = ""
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
	RemoveMirroredUserDrive(letter, mirroredTarget)
	NotifyExplorerDriveRemoved(letter)
	if fsImpl != nil {
		fsImpl.CloseBackend()
	}
	applog.Warn("WATCHDOG", driveID, "检测到盘符 %s 的 WinFsp 挂载意外退出，守护程序将在目标地址可连通时自动重新挂载", letter)
	m.emitChanged()
}
