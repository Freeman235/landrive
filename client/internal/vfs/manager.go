//go:build windows

package vfs

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/winfsp/cgofuse/fuse"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/transport"
	"landrive/client/internal/upload"
	"landrive/client/internal/winfspnative"
	"landrive/shared/protocol"
)

type lanDriveController interface {
	MarkHandleRevoked(remoteID uint64, relPath, reason string)
	SwapSession(newSess *transport.Session)
}

func useLegacyFuseForLanDrive() bool {
	return strings.TrimSpace(os.Getenv("LANDRIVE_LEGACY_FUSE")) == "1"
}

func useLegacyFuseForSMB() bool {
	return strings.TrimSpace(os.Getenv("LANDRIVE_LEGACY_FUSE")) == "1" ||
		strings.TrimSpace(os.Getenv("LANDRIVE_LEGACY_SMB_FUSE")) == "1"
}

// DriveRuntimeView merges persistent DriveConfig with live mount state and capacity metrics for UI display.
type DriveRuntimeView struct {
	config.DriveConfig
	Connected         bool      `json:"connected"`
	Connecting        bool      `json:"connecting"`
	StatusText        string    `json:"status_text"`
	LastError         string    `json:"last_error,omitempty"`
	Role               string    `json:"role,omitempty"`
	AccessLevel        string    `json:"access_level,omitempty"`
	FingerprintPretty  string    `json:"fingerprint_pretty,omitempty"`
	EffectiveMountMode string    `json:"effective_mount_mode"` // "network" | "local"
	VolumePrefix       string    `json:"volume_prefix,omitempty"`
	MountMgr           bool      `json:"mount_mgr,omitempty"`
	WatchdogWaiting    bool      `json:"watchdog_waiting,omitempty"`
	Space              SpaceInfo `json:"space"`
}

type mountedEntry struct {
	driveID          string
	protocol         string
	driveLetter      string
	volumePrefix     string
	mountMgr         bool
	mirroredTarget   string
	host             MountHost
	fsImpl           MountBackend
	ldFS             lanDriveController
	ldSess           *transport.Session
	connecting       bool
	connected        bool
	desiredConnected bool
	watchdogWaiting  bool
	watchdogPaused   bool
	watchdogChecking bool
	unhealthyCount   int
	statusText       string
	lastError        string
	space            SpaceInfo
	reconnecting     bool
	stopReconnCh     chan struct{}
}

// DriveManager manages concurrent multi-protocol mounts (LanDrive, SMB Union, SFTP, WebDAV).
type DriveManager struct {
	mu             sync.Mutex
	cfg            *config.ClientConfig
	diskCache      *DiskCache
	uploader       *upload.Manager
	entries        map[string]*mountedEntry
	stopWatchdogCh chan struct{}
	stopWatchOnce  sync.Once

	OnTOFU         transport.TOFUConfirmFunc
	OnFPMismatch   transport.FingerprintMismatchFunc
	OnLockConflict func(driveName, currentUser string, ev protocol.LockConflictNotifyPush)
	OnChanged      func()
}

func NewDriveManager(cfg *config.ClientConfig) *DriveManager {
	_, _, _, _, _, diskMB, _, _, _ := cfg.GetOptions()
	m := &DriveManager{
		cfg:            cfg,
		diskCache:      NewDiskCache("", diskMB),
		entries:        make(map[string]*mountedEntry),
		stopWatchdogCh: make(chan struct{}),
	}
	go m.watchdogLoop()
	return m
}

func (m *DriveManager) StopWatchdog() {
	m.stopWatchOnce.Do(func() {
		if m.stopWatchdogCh != nil {
			close(m.stopWatchdogCh)
		}
	})
}

// Close gracefully stops the watchdog, unmounts all drives, and shuts down the persistent SSD disk cache.
func (m *DriveManager) Close() {
	m.StopWatchdog()
	m.DisconnectAll()
	if m.diskCache != nil {
		m.diskCache.Close()
	}
}

func (m *DriveManager) SetUploadManager(u *upload.Manager) {
	m.mu.Lock()
	m.uploader = u
	m.mu.Unlock()
}

func sanitizeUNCComponent(s, fallback string) string {
	s = strings.TrimSpace(s)
	replacer := strings.NewReplacer(
		`\`, "_", `/`, "_", `:`, "_", `*`, "_", `?`, "_",
		`"`, "_", `<`, "_", `>`, "_", `|`, "_", ",", " ",
	)
	s = strings.TrimSpace(replacer.Replace(s))
	if s == "" {
		return fallback
	}
	if len([]rune(s)) > 32 {
		s = string([]rune(s)[:32])
	}
	return s
}

func buildNetworkVolumePrefix(drv *config.DriveConfig, letter string, existing map[string]*mountedEntry) string {
	// Always use a pure virtual, non-IP server prefix ("\landrive\<share>") instead of raw LAN IPs.
	// Using a real IP as the UNC server causes Windows MUP (every 15 minutes when PrefixCacheTimeoutInSeconds=900
	// expires) to probe LanmanWorkstation (SMB 445) / WebClient (HTTP 80) against that IP, stalling drive Stat calls.
	const virtualServer = "landrive"
	safeShare := sanitizeUNCComponent(drv.Name, strings.TrimSuffix(letter, ":"))
	prefix := `\` + virtualServer + `\` + safeShare

	// Ensure UNC VolumePrefix uniqueness across concurrently mounted drives to avoid WinFsp name collision.
	for id, e := range existing {
		if id != drv.ID && (e.connected || e.connecting) && strings.EqualFold(e.volumePrefix, prefix) {
			prefix = `\` + virtualServer + `\` + safeShare + "-" + strings.TrimSuffix(letter, ":")
			break
		}
	}
	return prefix
}

func resolveMountAsNetwork(driveMountMode string, globalMountAsNetwork bool) bool {
	switch strings.ToLower(strings.TrimSpace(driveMountMode)) {
	case "local":
		return false
	case "network":
		return true
	default:
		return globalMountAsNetwork
	}
}

func (m *DriveManager) emitChanged() {
	if m.OnChanged != nil {
		go m.OnChanged()
	}
}

func (m *DriveManager) ListViews() []DriveRuntimeView {
	drives := m.cfg.ListDrives()
	_, _, _, _, _, _, globalMountNet, _, _ := m.cfg.GetOptions()
	m.mu.Lock()
	defer m.mu.Unlock()

	views := make([]DriveRuntimeView, 0, len(drives))
	for _, d := range drives {
		effMode := "local"
		if resolveMountAsNetwork(d.MountMode, globalMountNet) {
			effMode = "network"
		}
		v := DriveRuntimeView{
			DriveConfig:        d,
			StatusText:         "未连接",
			EffectiveMountMode: effMode,
			Space:              SpaceInfo{Unlimited: d.Protocol == config.ProtoWebDAV},
		}
		if e, ok := m.entries[d.ID]; ok {
			v.Connected = e.connected
			v.Connecting = e.connecting
			v.WatchdogWaiting = e.watchdogWaiting && e.desiredConnected && !e.connected && !e.connecting && !e.watchdogPaused
			v.StatusText = e.statusText
			v.LastError = e.lastError
			v.Space = e.space
			if e.connected || e.connecting {
				if e.volumePrefix != "" {
					v.EffectiveMountMode = "network"
					v.VolumePrefix = e.volumePrefix
				} else {
					v.EffectiveMountMode = "local"
					v.MountMgr = e.mountMgr
				}
			}
			if e.ldSess != nil {
				v.Role = e.ldSess.Role
				v.AccessLevel = e.ldSess.AccessLevel
				v.FingerprintPretty = e.ldSess.FingerprintPretty
			}
		}
		views = append(views, v)
	}
	return views
}

func (m *DriveManager) ConnectedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.entries {
		if e.connected {
			n++
		}
	}
	return n
}

func (m *DriveManager) RefreshAllSpaces() {
	m.mu.Lock()
	list := make([]*mountedEntry, 0, len(m.entries))
	for _, e := range m.entries {
		if e.connected && e.fsImpl != nil {
			list = append(list, e)
		}
	}
	m.mu.Unlock()

	changed := false
	for _, e := range list {
		si := e.fsImpl.GetSpaceInfo()
		m.mu.Lock()
		if cur, ok := m.entries[e.driveID]; ok && cur.connected {
			if cur.space != si {
				cur.space = si
				changed = true
			}
		}
		m.mu.Unlock()
	}
	if changed {
		m.emitChanged()
	}
}

func (m *DriveManager) ConnectAutoMounts() {
	drives := m.cfg.ListDrives()
	for _, d := range drives {
		if d.AutoMount {
			go func(id string) {
				_ = m.Connect(id)
			}(d.ID)
		}
	}
}

func (m *DriveManager) ConnectAll() {
	drives := m.cfg.ListDrives()
	for _, d := range drives {
		go func(id string) {
			_ = m.Connect(id)
		}(d.ID)
	}
}

func (m *DriveManager) DisconnectAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.entries))
	for id, e := range m.entries {
		if e.connected || e.connecting || e.desiredConnected {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.Disconnect(id)
	}
}

func (m *DriveManager) ClearAllCaches() {
	m.mu.Lock()
	list := make([]MountBackend, 0, len(m.entries))
	for _, e := range m.entries {
		if e.connected && e.fsImpl != nil {
			list = append(list, e.fsImpl)
		}
	}
	m.mu.Unlock()
	for _, fsImpl := range list {
		fsImpl.ClearCache()
	}
	if m.diskCache != nil {
		m.diskCache.Clear()
	}
	applog.Info("CACHE", "", "已手动清空全部已挂载磁盘的内存读缓存、元数据缓存与本地 SSD 磁盘缓存")
}

func (m *DriveManager) UpdateDiskCacheMB(mb int) {
	if m.diskCache != nil {
		m.diskCache.SetMaxMB(mb)
	}
}

func (m *DriveManager) GetDiskCacheStats() DiskCacheStats {
	if m.diskCache == nil {
		return DiskCacheStats{}
	}
	return m.diskCache.Stats()
}

func (m *DriveManager) GetTotalCacheStats() CacheStats {
	m.mu.Lock()
	list := make([]MountBackend, 0, len(m.entries))
	for _, e := range m.entries {
		if e.connected && e.fsImpl != nil {
			list = append(list, e.fsImpl)
		}
	}
	m.mu.Unlock()

	var total CacheStats
	for _, fsImpl := range list {
		st := fsImpl.GetCacheStats()
		total.UsedBytes += st.UsedBytes
		total.MaxBytes += st.MaxBytes
		total.BlockCount += st.BlockCount
		total.HitCount += st.HitCount
		total.MissCount += st.MissCount
	}
	return total
}

func (m *DriveManager) Connect(driveID string) error {
	drv, ok := m.cfg.GetDrive(driveID)
	if !ok {
		return fmt.Errorf("未找到磁盘配置 (%s)", driveID)
	}
	_, _, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, _, mountAsNetwork, asyncUpload, watchdogEnabled := m.cfg.GetOptions()

	m.mu.Lock()
	if cur, exists := m.entries[driveID]; exists && (cur.connected || cur.connecting) {
		cur.desiredConnected = true
		cur.watchdogPaused = false
		m.mu.Unlock()
		return nil
	}
	letter := config.NormalizeDriveLetter(drv.DriveLetter)
	volumePrefix := ""
	if resolveMountAsNetwork(drv.MountMode, mountAsNetwork) {
		volumePrefix = buildNetworkVolumePrefix(drv, letter, m.entries)
	}
	uploader := m.uploader
	entry := &mountedEntry{
		driveID:          driveID,
		protocol:         drv.Protocol,
		driveLetter:      letter,
		volumePrefix:     volumePrefix,
		connecting:       true,
		desiredConnected: true,
		watchdogWaiting:  false,
		watchdogPaused:   false,
		unhealthyCount:   0,
		statusText:       "正在连接...",
	}
	m.entries[driveID] = entry
	m.mu.Unlock()
	m.emitChanged()

	applog.Info(strings.ToUpper(drv.Protocol), driveID, "开始连接磁盘「%s」至 %s ...", drv.Name, entry.driveLetter)

	var fsImpl MountBackend
	var legacyFS MountableFS
	var nativeFS winfspnative.NativeFS
	var nativePosixDelete bool
	var engineLabel string
	var ldFS lanDriveController
	var ldSess *transport.Session
	var volName string
	var err error

	volName = strings.TrimSpace(drv.Name)
	if volName == "" {
		volName = "LanDrive"
	}

	switch drv.Protocol {
	case config.ProtoLanDrive:
		serverAddr := strings.TrimSpace(drv.ServerAddr)
		if serverAddr == "" && drv.Host != "" {
			port := drv.Port
			if port <= 0 {
				port = 9443
			}
			serverAddr = fmt.Sprintf("%s:%d", drv.Host, port)
		}
		trustedFP := m.cfg.GetTrustedFingerprint(serverAddr)
		ldSess, err = transport.Dial(transport.DialOptions{
			ServerAddr:    serverAddr,
			Username:      drv.Username,
			Password:      drv.GetPassword(),
			ShareName:     drv.ShareName,
			TrustedFP:     trustedFP,
			OnTOFUConfirm: m.OnTOFU,
			OnFPMismatch:  m.OnFPMismatch,
			OnSaveTrustedFP: func(rawHex string) error {
				return m.cfg.SaveTrustedFingerprint(serverAddr, rawHex)
			},
			OnHandleRevoked: func(handleID uint64, relPath, reason string) {
				if ldFS != nil {
					ldFS.MarkHandleRevoked(handleID, relPath, reason)
				}
				applog.Warn("LANDRIVE", driveID, "管理员强制解除了句柄 #%d (%s)", handleID, relPath)
			},
			OnLockConflict: func(ev protocol.LockConflictNotifyPush) {
				holder := ev.HolderUser + "(" + ev.HolderHost + ")"
				if ev.ConflictType == "LOCAL_HOST" {
					holder = fmt.Sprintf("宿主机 %s(PID:%d)", ev.LocalProcessName, ev.LocalPID)
				}
				applog.Warn("LOCK", driveID, "文件冲突：%s:%s 正被 %s 占用", ev.ShareName, ev.RelPath, holder)
				if m.OnLockConflict != nil {
					m.OnLockConflict(drv.Name, drv.Username, ev)
				}
			},
			OnDisconnected: func(dErr error) {
				applog.Warn("LANDRIVE", driveID, "连接中断 (%v)，正在自动重连...", dErr)
				go m.reconnectLanDriveLoop(driveID)
			},
		})
		if err == nil {
			if useLegacyFuseForLanDrive() {
				leg := NewLanDriveFS(driveID, entry.driveLetter, ldSess, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload)
				ldFS = leg
				legacyFS = leg
				fsImpl = leg
				engineLabel = "cgofuse"
			} else {
				lnfs := NewLanDriveNativeFS(driveID, entry.driveLetter, ldSess, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload)
				lnfs.SetVolumeName(volName)
				ldFS = lnfs
				nativeFS = lnfs
				nativePosixDelete = ldSess != nil && ldSess.HasCap(protocol.ServerCapCleanupDelete)
				fsImpl = lnfs
				engineLabel = "WinFsp Native"
			}
		}

	case config.ProtoSMB:
		if useLegacyFuseForSMB() {
			sfs, sErr := NewSMBUnionFS(drv, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload)
			legacyFS, fsImpl, err = sfs, sfs, sErr
			engineLabel = "cgofuse"
		} else {
			snfs, sErr := NewSMBNativeFS(drv, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload, forceGoSMB2())
			err = sErr
			if err == nil {
				snfs.SetVolumeName(volName)
				nativeFS = snfs
				fsImpl = snfs
				nativePosixDelete = snfs.UsesNativeUNC()
				if snfs.UsesNativeUNC() {
					engineLabel = "WinFsp Native + Windows UNC"
				} else {
					engineLabel = "WinFsp Native + go-smb2"
				}
			}
		}

	case config.ProtoSFTP:
		sfs, sErr := NewSFTPFS(drv, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload)
		legacyFS, fsImpl, err = sfs, sfs, sErr
		engineLabel = "cgofuse"

	case config.ProtoWebDAV:
		wfs, wErr := NewWebDAVFS(drv, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, m.diskCache, uploader, asyncUpload)
		legacyFS, fsImpl, err = wfs, wfs, wErr
		engineLabel = "cgofuse"

	default:
		err = fmt.Errorf("不支持的协议类型: %s", drv.Protocol)
	}

	if err != nil {
		permAuthErr := isPermanentAuthOrCertError(err)
		m.mu.Lock()
		cur, still := m.entries[driveID]
		cancelled := !still || cur != entry || !cur.desiredConnected
		if !cancelled {
			entry.connecting = false
			entry.connected = false
			entry.lastError = err.Error()
			if permAuthErr {
				entry.watchdogPaused = true
				entry.watchdogWaiting = false
				entry.statusText = "认证或配置失败"
			} else if watchdogEnabled && entry.desiredConnected {
				entry.watchdogWaiting = true
				entry.statusText = "连接失败，守护等待连通..."
			} else {
				entry.statusText = "连接失败"
			}
		}
		m.mu.Unlock()
		if cancelled {
			return nil
		}
		if permAuthErr {
			applog.Error(strings.ToUpper(drv.Protocol), driveID, "连接磁盘「%s」认证/证书校验失败，守护程序已暂停该盘自动重连: %v", drv.Name, err)
		} else {
			applog.Error(strings.ToUpper(drv.Protocol), driveID, "连接磁盘「%s」失败: %v", drv.Name, err)
		}
		m.emitChanged()
		return err
	}

	// Abort cleanly if user clicked Disconnect while backend dial was in flight.
	m.mu.Lock()
	cur, still := m.entries[driveID]
	dialCancelled := !still || cur != entry || !cur.desiredConnected
	m.mu.Unlock()
	if dialCancelled {
		fsImpl.CloseBackend()
		return nil
	}

	var host MountHost
	var usedMountMgr bool
	var mErr error
	onExit := func() {
		m.handleUnexpectedMountExit(driveID, entry)
	}
	if nativeFS != nil {
		host, usedMountMgr, mErr = mountNativeHost(nativeFS, entry.driveLetter, volName, volumePrefix, fileInfoTimeoutMs, drv.ReadOnly, nativePosixDelete, onExit)
	} else {
		var fh *fuse.FileSystemHost
		fh, usedMountMgr, mErr = mountFuseHost(legacyFS, entry.driveLetter, volName, volumePrefix, fileInfoTimeoutMs, drv.ReadOnly, onExit)
		if mErr == nil && fh != nil {
			host = fuseHostAdapter{host: fh}
		}
	}
	if mErr != nil {
		fsImpl.CloseBackend()
		m.mu.Lock()
		cur, still := m.entries[driveID]
		cancelled := !still || cur != entry || !cur.desiredConnected
		if !cancelled {
			entry.connecting = false
			entry.connected = false
			entry.lastError = mErr.Error()
			if watchdogEnabled && entry.desiredConnected {
				entry.watchdogWaiting = true
				entry.statusText = "挂载失败，守护等待重试..."
			} else {
				entry.statusText = "挂载失败"
			}
		}
		m.mu.Unlock()
		if cancelled {
			return nil
		}
		applog.Error("WINFSP", driveID, "挂载磁盘「%s」到 %s 失败: %v", drv.Name, entry.driveLetter, mErr)
		m.emitChanged()
		return mErr
	}

	var mirroredTarget string
	// Under NT AUTHORITY\SYSTEM, WinFsp network drives land natively in \GLOBAL?? and are visible to all sessions.
	// Only mirror across UAC tokens when running as an interactive elevated Administrator (non-SYSTEM).
	if volumePrefix != "" && IsProcessElevated() && !IsRunningAsSystem() {
		if mt, ok := MirrorDriveToLinkedUserSession(entry.driveLetter, volumePrefix); ok {
			mirroredTarget = mt
		}
	}

	space := fsImpl.GetSpaceInfo()

	m.mu.Lock()
	cur, still = m.entries[driveID]
	if !still || cur != entry || !cur.desiredConnected {
		m.mu.Unlock()
		_ = host.Unmount()
		RemoveMirroredUserDrive(entry.driveLetter, mirroredTarget)
		NotifyExplorerDriveRemoved(entry.driveLetter)
		fsImpl.CloseBackend()
		return nil
	}
	entry.host = host
	entry.mountMgr = usedMountMgr
	entry.mirroredTarget = mirroredTarget
	entry.fsImpl = fsImpl
	entry.ldFS = ldFS
	entry.ldSess = ldSess
	entry.connecting = false
	entry.connected = true
	entry.watchdogWaiting = false
	entry.watchdogPaused = false
	entry.unhealthyCount = 0
	entry.statusText = "已连接"
	entry.lastError = ""
	entry.space = space
	m.mu.Unlock()

	if engineLabel == "" {
		engineLabel = "cgofuse"
	}
	if volumePrefix != "" {
		if mirroredTarget != "" {
			applog.Info(strings.ToUpper(drv.Protocol), driveID, "成功挂载网络磁盘「%s」至 %s (%s, NTFS, %s, 已同步映射至桌面用户会话)", drv.Name, entry.driveLetter, volumePrefix, engineLabel)
		} else {
			applog.Info(strings.ToUpper(drv.Protocol), driveID, "成功挂载网络磁盘「%s」至 %s (%s, NTFS, %s)", drv.Name, entry.driveLetter, volumePrefix, engineLabel)
		}
	} else if usedMountMgr {
		applog.Info(strings.ToUpper(drv.Protocol), driveID, "成功挂载本地磁盘「%s」至 %s (Windows Mount Manager 全局卷, NTFS, %s)", drv.Name, entry.driveLetter, engineLabel)
	} else {
		applog.Info(strings.ToUpper(drv.Protocol), driveID, "成功挂载本地磁盘「%s」至 %s (会话级本地卷, NTFS, %s；如需完整 Mount Manager 路径解析请以管理员身份运行)", drv.Name, entry.driveLetter, engineLabel)
	}
	m.emitChanged()
	return nil
}

func (m *DriveManager) Disconnect(driveID string) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	if !ok {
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
	e.desiredConnected = false
	e.watchdogWaiting = false
	e.watchdogPaused = false
	e.unhealthyCount = 0
	e.statusText = "未连接"
	e.lastError = ""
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
	if wasConnected {
		applog.Info("MOUNT", driveID, "已安全断开并卸载盘符 %s", letter)
	}
	m.emitChanged()
}

func (m *DriveManager) ListLanDriveLocks(driveID, relPath string) (*protocol.ListLocksResp, error) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	var sess *transport.Session
	if ok && e.connected {
		sess = e.ldSess
	}
	m.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return nil, fmt.Errorf("所选 LanDrive 磁盘尚未连接")
	}
	return sess.ListLocks(relPath)
}

func (m *DriveManager) ForceUnlockLanDrive(driveID string, handleID uint64) (*protocol.ForceUnlockResp, error) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	var sess *transport.Session
	if ok && e.connected {
		sess = e.ldSess
	}
	m.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return nil, fmt.Errorf("所选 LanDrive 磁盘尚未连接")
	}
	resp, err := sess.ForceUnlock(handleID)
	if err == nil && resp.Code == protocol.ErrOK {
		applog.Warn("LOCK", driveID, "管理员已强制解除占用句柄 #%d", handleID)
	}
	return resp, err
}

func (m *DriveManager) reconnectLanDriveLoop(driveID string) {
	m.mu.Lock()
	e, ok := m.entries[driveID]
	if !ok || !e.connected || e.reconnecting {
		m.mu.Unlock()
		return
	}
	e.reconnecting = true
	stopCh := make(chan struct{})
	e.stopReconnCh = stopCh
	e.statusText = "网络中断，重连中..."
	ldFS := e.ldFS
	m.mu.Unlock()
	m.emitChanged()

	backoff := 300 * time.Millisecond
	attempt := 0
	for {
		select {
		case <-stopCh:
			return
		case <-time.After(backoff):
		}
		attempt++

		drv, exists := m.cfg.GetDrive(driveID)
		if !exists {
			return
		}
		serverAddr := strings.TrimSpace(drv.ServerAddr)
		if serverAddr == "" && drv.Host != "" {
			port := drv.Port
			if port <= 0 {
				port = 9443
			}
			serverAddr = fmt.Sprintf("%s:%d", drv.Host, port)
		}
		newSess, err := transport.Dial(transport.DialOptions{
			ServerAddr:    serverAddr,
			Username:      drv.Username,
			Password:      drv.GetPassword(),
			ShareName:     drv.ShareName,
			TrustedFP:     m.cfg.GetTrustedFingerprint(serverAddr),
			OnTOFUConfirm: m.OnTOFU,
			OnFPMismatch:  m.OnFPMismatch,
			OnSaveTrustedFP: func(rawHex string) error {
				return m.cfg.SaveTrustedFingerprint(serverAddr, rawHex)
			},
			OnHandleRevoked: func(handleID uint64, relPath, reason string) {
				if ldFS != nil {
					ldFS.MarkHandleRevoked(handleID, relPath, reason)
				}
				applog.Warn("LANDRIVE", driveID, "管理员强制解除了句柄 #%d (%s)", handleID, relPath)
			},
			OnLockConflict: func(ev protocol.LockConflictNotifyPush) {
				holder := ev.HolderUser + "(" + ev.HolderHost + ")"
				if ev.ConflictType == "LOCAL_HOST" {
					holder = fmt.Sprintf("宿主机 %s(PID:%d)", ev.LocalProcessName, ev.LocalPID)
				}
				applog.Warn("LOCK", driveID, "文件冲突：%s:%s 正被 %s 占用", ev.ShareName, ev.RelPath, holder)
				if m.OnLockConflict != nil {
					m.OnLockConflict(drv.Name, drv.Username, ev)
				}
			},
			OnDisconnected: func(dErr error) {
				applog.Warn("LANDRIVE", driveID, "连接中断 (%v)，正在自动重连...", dErr)
				go m.reconnectLanDriveLoop(driveID)
			},
		})
		if err == nil {
			m.mu.Lock()
			if cur, still := m.entries[driveID]; still && cur.connected {
				cur.ldSess = newSess
				cur.reconnecting = false
				cur.stopReconnCh = nil
				cur.statusText = "已连接"
				cur.lastError = ""
				if cur.ldFS != nil {
					cur.ldFS.SwapSession(newSess)
				}
			} else {
				newSess.Close()
			}
			m.mu.Unlock()
			applog.Info("LANDRIVE", driveID, "磁盘「%s」已自动恢复连接", drv.Name)
			m.emitChanged()
			return
		}
		if isPermanentAuthOrCertError(err) {
			m.mu.Lock()
			if cur, still := m.entries[driveID]; still && cur.reconnecting {
				cur.reconnecting = false
				cur.stopReconnCh = nil
				cur.watchdogPaused = true
				cur.watchdogWaiting = false
				cur.statusText = "认证或配置失败"
				cur.lastError = err.Error()
			}
			m.mu.Unlock()
			applog.Error("LANDRIVE", driveID, "磁盘「%s」自动重连遇到认证/证书错误，已暂停自动重连: %v", drv.Name, err)
			m.emitChanged()
			return
		}
		if attempt == 1 || attempt%4 == 0 {
			applog.Warn("LANDRIVE", driveID, "磁盘「%s」自动重连第 %d 次失败: %v", drv.Name, attempt, err)
		}
		if backoff < 16*time.Second {
			backoff *= 2
			if backoff > 16*time.Second {
				backoff = 16 * time.Second
			}
		}
	}
}
