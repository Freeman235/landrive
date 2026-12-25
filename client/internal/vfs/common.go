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
	"landrive/client/internal/winfspnative"
)

// MountHost abstracts both legacy cgofuse (*fuse.FileSystemHost) and native WinFsp (*winfspnative.Host).
type MountHost interface {
	Unmount() error
}

// MountBackend defines the management methods shared by both cgofuse and native WinFsp filesystems.
type MountBackend interface {
	GetSpaceInfo() SpaceInfo
	GetCacheStats() CacheStats
	ClearCache()
	HealthCheck() error
	CloseBackend()
}

// SpaceInfo represents live capacity metrics rendered on each drive card.
type SpaceInfo struct {
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
	Unlimited  bool   `json:"unlimited"`
}

// MountableFS is implemented by every legacy cgofuse protocol filesystem (LanDrive legacy, SMB, SFTP, WebDAV).
type MountableFS interface {
	fuse.FileSystemInterface
	ReadyChan() <-chan struct{}
	MountBackend
}

type fuseHostAdapter struct {
	host *fuse.FileSystemHost
}

func (a fuseHostAdapter) Unmount() error {
	if a.host != nil && !a.host.Unmount() {
		return fmt.Errorf("cgofuse unmount returned false")
	}
	return nil
}

// readySignal is embedded in every FS to synchronize exact WinFsp Init() completion.
type readySignal struct {
	once sync.Once
	ch   chan struct{}
}

func newReadySignal() readySignal {
	return readySignal{ch: make(chan struct{})}
}

func (r *readySignal) signalReady() {
	r.once.Do(func() {
		if r.ch != nil {
			close(r.ch)
		}
	})
}

func (r *readySignal) ReadyChan() <-chan struct{} {
	return r.ch
}

// ReadAheadBuf implements a lightweight per-handle read-ahead buffer (default 256KB, 500ms TTL)
// that coalesces Office/PowerPoint 4KB ZIP/OLE random & sequential small reads into large network fetches
// while staying strictly invalidated on any write, truncate, or TTL expiry.
type ReadAheadBuf struct {
	mu      sync.Mutex
	size    int
	ttl     time.Duration
	offset  int64
	data    []byte
	fetched time.Time
}

func NewReadAheadBuf(kb int) *ReadAheadBuf {
	if kb <= 0 {
		return nil
	}
	return &ReadAheadBuf{
		size: kb * 1024,
		ttl:  500 * time.Millisecond,
	}
}

func (r *ReadAheadBuf) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.data = nil
	r.fetched = time.Time{}
	r.mu.Unlock()
}

// Read satisfies small reads from the short-TTL window or fetches a full window from remote via fetchFn.
func (r *ReadAheadBuf) Read(dst []byte, offset int64, fetchFn func(buf []byte, off int64) (int, int)) int {
	if r == nil || len(dst) >= r.size {
		n, rc := fetchFn(dst, offset)
		if rc != 0 {
			return rc
		}
		return n
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if len(r.data) > 0 && now.Sub(r.fetched) <= r.ttl {
		end := r.offset + int64(len(r.data))
		if offset >= r.offset && offset < end {
			avail := int(end - offset)
			if avail >= len(dst) || len(r.data) < r.size {
				start := int(offset - r.offset)
				n := copy(dst, r.data[start:])
				return n
			}
		}
	}

	// Refill window starting at offset
	buf := make([]byte, r.size)
	n, rc := fetchFn(buf, offset)
	if rc != 0 {
		r.data = nil
		return rc
	}
	r.offset = offset
	r.data = buf[:n]
	r.fetched = time.Now()
	return copy(dst, r.data)
}

// buildMountTarget resolves the WinFsp mountpoint string.
// For local disk mounts (volumePrefix == "") running with Administrator privileges, using \\.\X:
// registers the volume with Windows Mount Manager (\GLOBAL??) so GetFinalPathNameByHandleW /
// GetVolumeNameForVolumeMountPointW succeed (preventing Error 1005 in IDEs, Git, Go/Rust/Node tools)
// and the drive is visible across both standard and elevated processes.
func buildMountTarget(driveLetter, volumePrefix string, elevated bool) (mountTarget string, useMountMgr bool) {
	dl := strings.TrimSpace(driveLetter)
	if strings.TrimSpace(volumePrefix) == "" && elevated && len(dl) == 2 && dl[1] == ':' {
		return `\\.\` + dl, true
	}
	return dl, false
}

// buildWinFspMountOpts constructs the WinFsp-FUSE mount options.
// ExactFileSystemName=NTFS (supported since WinFsp 1.5) reports "NTFS" without the "FUSE-" prefix
// so Windows tools, IDEs, and third-party apps recognize the mounted volume cleanly.
// FileSecurity grants Full Access to SYSTEM (SY), Administrators (BA), and Authenticated Users (AU)
// (or Read+Execute when readOnly=true): when running as the NT AUTHORITY\SYSTEM service with
// uid=-1/gid=-1, WinFsp otherwise assigns SYSTEM as owner and gives users only (RX,WD,AD,WA),
// omitting FILE_WRITE_EA and DELETE so standard-user overwrites/truncates fail with Access is denied.
// Using SY/BA/AU avoids exposing the mounted volume to anonymous/guest/Everyone (WD).
func buildWinFspMountOpts(volName, volumePrefix string, fileInfoTimeoutMs int, readOnly bool) ([]string, string) {
	if fileInfoTimeoutMs < 0 {
		fileInfoTimeoutMs = 0
	}
	dirTimeoutMs := fileInfoTimeoutMs
	safeVol := strings.ReplaceAll(volName, ",", " ")
	if len([]rune(safeVol)) > 32 {
		safeVol = string([]rune(safeVol)[:32])
	}
	fileSecurity := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;AU)"
	if readOnly {
		fileSecurity = "D:P(A;;FRFX;;;SY)(A;;FRFX;;;BA)(A;;FRFX;;;AU)"
	}
	mountOpts := []string{
		"-o", "uid=-1",
		"-o", "gid=-1",
		"-o", fmt.Sprintf("FileInfoTimeout=%d", fileInfoTimeoutMs),
		"-o", fmt.Sprintf("DirInfoTimeout=%d", dirTimeoutMs),
		"-o", "VolumeInfoTimeout=2000",
		"-o", "ThreadCount=16",
		"-o", fmt.Sprintf("volname=%s", safeVol),
		"--ExactFileSystemName=NTFS",
		"--FileSecurity=" + fileSecurity,
	}
	if strings.TrimSpace(volumePrefix) != "" {
		// Pass as standalone --VolumePrefix=\Server\Share so spaces/commas/Chinese names are preserved verbatim in WinFsp FUSE.
		mountOpts = append(mountOpts, "--VolumePrefix="+volumePrefix)
	}
	return mountOpts, safeVol
}

func mountFuseHostOnce(fsImpl MountableFS, driveLetter, mountTarget, safeVol, volumePrefix string, mountOpts []string, onUnexpectedExit func()) (*fuse.FileSystemHost, bool, error) {
	host := fuse.NewFileSystemHost(fsImpl)
	host.SetCapReaddirPlus(true)
	host.SetCapCaseInsensitive(true)

	mountErrCh := make(chan error, 1)
	mountDoneCh := make(chan struct{})
	var mountOKMu sync.Mutex
	mountReturnedOK := false
	var handoffMu sync.Mutex
	handedOff := false
	go func() {
		ok := host.Mount(mountTarget, mountOpts)
		mountOKMu.Lock()
		mountReturnedOK = ok
		mountOKMu.Unlock()
		close(mountDoneCh)

		handoffMu.Lock()
		isHandedOff := handedOff
		handoffMu.Unlock()
		if !isHandedOff {
			if !ok {
				mountErrCh <- fmt.Errorf("WinFsp 挂载盘符 %s 失败（请检查 WinFsp 服务状态或盘符是否冲突）", driveLetter)
			} else {
				mountErrCh <- fmt.Errorf("WinFsp 挂载盘符 %s 启动后提前退出", driveLetter)
			}
			return
		}
		if onUnexpectedExit != nil {
			onUnexpectedExit()
		}
	}()

	select {
	case mErr := <-mountErrCh:
		return nil, true, mErr
	case <-fsImpl.ReadyChan():
		// Wait until the kernel DosDevice symlink is genuinely reachable while watching for immediate WinFsp exit.
		rootPath := driveLetter + `\`
		deadline := time.Now().Add(4 * time.Second)
		statOK := false
		for time.Now().Before(deadline) {
			select {
			case <-mountDoneCh:
				mountOKMu.Lock()
				ok := mountReturnedOK
				mountOKMu.Unlock()
				if !ok {
					return nil, true, fmt.Errorf("WinFsp 挂载盘符 %s 启动后立即失败退出（请检查 WinFsp 服务与事件日志）", driveLetter)
				}
				return nil, true, fmt.Errorf("WinFsp 挂载盘符 %s 启动后提前退出", driveLetter)
			default:
			}
			if _, err := os.Stat(rootPath); err == nil {
				statOK = true
				break
			}
			time.Sleep(80 * time.Millisecond)
		}
		select {
		case <-mountDoneCh:
			return nil, true, fmt.Errorf("WinFsp 挂载盘符 %s 启动后异常退出", driveLetter)
		default:
		}
		if !statOK && !IsDriveLetterInUse(driveLetter) {
			_ = host.Unmount()
			return nil, true, fmt.Errorf("WinFsp 盘符 %s 未成功注册至系统卷表", driveLetter)
		}
		handoffMu.Lock()
		handedOff = true
		handoffMu.Unlock()

		if strings.TrimSpace(volumePrefix) != "" {
			SetNetworkDriveFriendlyLabel(volumePrefix, safeVol)
		}
		NotifyExplorerDriveAdded(driveLetter)
		go func(dl, vp, lbl string) {
			time.Sleep(500 * time.Millisecond)
			if strings.TrimSpace(vp) != "" {
				SetNetworkDriveFriendlyLabel(vp, lbl)
			}
			NotifyExplorerDriveAdded(dl)
		}(driveLetter, volumePrefix, safeVol)
		return host, false, nil
	case <-time.After(12 * time.Second):
		_ = host.Unmount()
		return nil, false, fmt.Errorf("WinFsp 挂载盘符 %s 超时（12秒），请尝试点击选项中的「修复 WinFsp 驱动」", driveLetter)
	}
}

// mountFuseHost mounts any MountableFS on driveLetter and waits for the real WinFsp Init() signal before returning.
// When volumePrefix is non-empty (e.g. `\landrive\NAS`), WinFsp registers the mount as a Windows Network Drive
// (\Device\WinFsp.Net / DRIVE_REMOTE). When volumePrefix is empty and the process is elevated, WinFsp registers
// the local disk via Windows Mount Manager (\\.\X:) with automatic fallback to standard X: if Mount Manager rejects it.
func mountFuseHost(fsImpl MountableFS, driveLetter, volName, volumePrefix string, fileInfoTimeoutMs int, readOnly bool, onUnexpectedExit func()) (*fuse.FileSystemHost, bool, error) {
	st := EnsureWinFspEnv()
	if !st.Installed {
		return nil, false, fmt.Errorf("未检测到 WinFsp 驱动，请先安装或修复 WinFsp")
	}
	if IsDriveLetterInUse(driveLetter) {
		return nil, false, fmt.Errorf("盘符 %s 已被系统占用，请选择其他空闲盘符", driveLetter)
	}

	mountOpts, safeVol := buildWinFspMountOpts(volName, volumePrefix, fileInfoTimeoutMs, readOnly)
	if strings.TrimSpace(volumePrefix) != "" {
		// Pre-register clean _LabelFromReg so Explorer/Files App hide "(\\landrive)" from the very first refresh.
		SetNetworkDriveFriendlyLabel(volumePrefix, safeVol)
	}

	mountTarget, useMountMgr := buildMountTarget(driveLetter, volumePrefix, st.IsElevated)
	host, earlyFail, err := mountFuseHostOnce(fsImpl, driveLetter, mountTarget, safeVol, volumePrefix, mountOpts, onUnexpectedExit)
	if err == nil {
		return host, useMountMgr, nil
	}
	if useMountMgr && earlyFail {
		applog.Warn("WINFSP", "", "通过 Windows Mount Manager (%s) 挂载本地盘失败，自动回退普通盘符 %s：%v", mountTarget, driveLetter, err)
		host2, _, err2 := mountFuseHostOnce(fsImpl, driveLetter, driveLetter, safeVol, volumePrefix, mountOpts, onUnexpectedExit)
		if err2 == nil {
			return host2, false, nil
		}
		return nil, false, err2
	}
	return nil, false, err
}

func mountNativeHostOnce(fsImpl winfspnative.NativeFS, driveLetter, mountTarget, safeVol, volumePrefix string, fileInfoTimeoutMs int, readOnly bool, supportsPosixDelete bool, onUnexpectedExit func()) (*winfspnative.Host, bool, error) {
	var handoffMu sync.Mutex
	handedOff := false

	host, err := winfspnative.NewHost(fsImpl, winfspnative.HostOptions{
		VolumeName:          safeVol,
		VolumePrefix:        volumePrefix,
		FileSystemName:      "NTFS",
		ReadOnly:            readOnly,
		FileInfoTimeoutMs:   uint32(fileInfoTimeoutMs),
		DirInfoTimeoutMs:    uint32(fileInfoTimeoutMs),
		VolumeInfoTimeoutMs: 2000,
		SecurityTimeoutMs:   uint32(fileInfoTimeoutMs),
		ThreadCount:         16,
		CaseSensitive:       false,
		SupportsPosixDelete: supportsPosixDelete,
		OnStopped: func(normally bool) {
			handoffMu.Lock()
			isHandedOff := handedOff
			handoffMu.Unlock()
			if isHandedOff && onUnexpectedExit != nil {
				onUnexpectedExit()
			}
		},
	})
	if err != nil {
		return nil, true, err
	}
	if err := host.Mount(mountTarget); err != nil {
		return nil, true, err
	}

	rootPath := driveLetter + `\`
	deadline := time.Now().Add(4 * time.Second)
	statOK := false
	var lastStatErr error
	for time.Now().Before(deadline) {
		select {
		case <-host.Done():
			return nil, true, fmt.Errorf("WinFsp 原生引擎挂载盘符 %s 启动后提前退出", driveLetter)
		default:
		}
		if _, sErr := os.Stat(rootPath); sErr == nil {
			statOK = true
			lastStatErr = nil
			break
		} else {
			lastStatErr = sErr
		}
		time.Sleep(80 * time.Millisecond)
	}
	select {
	case <-host.Done():
		return nil, true, fmt.Errorf("WinFsp 原生引擎挂载盘符 %s 启动后异常退出", driveLetter)
	default:
	}
	if !statOK {
		_ = host.Unmount()
		if lastStatErr != nil {
			return nil, true, fmt.Errorf("WinFsp 原生引擎挂载盘符 %s 后根目录探测失败: %v", driveLetter, lastStatErr)
		}
		return nil, true, fmt.Errorf("WinFsp 原生引擎盘符 %s 未成功注册至系统卷表", driveLetter)
	}

	handoffMu.Lock()
	handedOff = true
	handoffMu.Unlock()

	if strings.TrimSpace(volumePrefix) != "" {
		SetNetworkDriveFriendlyLabel(volumePrefix, safeVol)
	}
	NotifyExplorerDriveAdded(driveLetter)
	go func(dl, vp, lbl string) {
		time.Sleep(500 * time.Millisecond)
		if strings.TrimSpace(vp) != "" {
			SetNetworkDriveFriendlyLabel(vp, lbl)
		}
		NotifyExplorerDriveAdded(dl)
	}(driveLetter, volumePrefix, safeVol)
	return host, false, nil
}

// mountNativeHost mounts any winfspnative.NativeFS directly onto winfsp-x64.dll without cgofuse.
func mountNativeHost(fsImpl winfspnative.NativeFS, driveLetter, volName, volumePrefix string, fileInfoTimeoutMs int, readOnly bool, supportsPosixDelete bool, onUnexpectedExit func()) (MountHost, bool, error) {
	st := EnsureWinFspEnv()
	if !st.Installed {
		return nil, false, fmt.Errorf("未检测到 WinFsp 驱动，请先安装或修复 WinFsp")
	}
	if IsDriveLetterInUse(driveLetter) {
		return nil, false, fmt.Errorf("盘符 %s 已被系统占用，请选择其他空闲盘符", driveLetter)
	}
	if fileInfoTimeoutMs < 0 {
		fileInfoTimeoutMs = 0
	}
	safeVol := strings.ReplaceAll(volName, ",", " ")
	if len([]rune(safeVol)) > 32 {
		safeVol = string([]rune(safeVol)[:32])
	}
	if strings.TrimSpace(volumePrefix) != "" {
		SetNetworkDriveFriendlyLabel(volumePrefix, safeVol)
	}

	mountTarget, useMountMgr := buildMountTarget(driveLetter, volumePrefix, st.IsElevated)
	host, earlyFail, err := mountNativeHostOnce(fsImpl, driveLetter, mountTarget, safeVol, volumePrefix, fileInfoTimeoutMs, readOnly, supportsPosixDelete, onUnexpectedExit)
	if err == nil {
		return host, useMountMgr, nil
	}
	if useMountMgr && earlyFail {
		applog.Warn("WINFSP", "", "WinFsp 原生引擎通过 Mount Manager (%s) 挂载失败，自动回退普通盘符 %s：%v", mountTarget, driveLetter, err)
		host2, _, err2 := mountNativeHostOnce(fsImpl, driveLetter, driveLetter, safeVol, volumePrefix, fileInfoTimeoutMs, readOnly, supportsPosixDelete, onUnexpectedExit)
		if err2 == nil {
			return host2, false, nil
		}
		return nil, false, err2
	}
	return nil, false, err
}

func fillPosixStat(st *fuse.Stat_t, isDir bool, size int64, modTime time.Time, readOnly bool) {
	if isDir {
		if readOnly {
			st.Mode = fuse.S_IFDIR | 0555
		} else {
			st.Mode = fuse.S_IFDIR | 0777
		}
		st.Nlink = 2
	} else {
		if readOnly {
			st.Mode = fuse.S_IFREG | 0444
			st.Flags |= fuse.UF_READONLY
		} else {
			st.Mode = fuse.S_IFREG | 0777
		}
		st.Nlink = 1
		st.Size = size
	}
	st.Blksize = 65536
	st.Blocks = (st.Size + 511) / 512
	if !modTime.IsZero() {
		ts := fuse.NewTimespec(modTime)
		st.Mtim = ts
		st.Atim = ts
		st.Ctim = ts
		st.Birthtim = ts
	}
}

func mapOSFileErr(err error) int {
	if err == nil {
		return 0
	}
	if os.IsNotExist(err) {
		return -fuse.ENOENT
	}
	if os.IsExist(err) {
		return -fuse.EEXIST
	}
	if os.IsPermission(err) {
		return -fuse.EACCES
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"), strings.Contains(msg, "no such file"), strings.Contains(msg, "does not exist"), strings.Contains(msg, "object name not found"):
		return -fuse.ENOENT
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "file exists"):
		return -fuse.EEXIST
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "access is denied"), strings.Contains(msg, "status_access_denied"):
		return -fuse.EACCES
	case strings.Contains(msg, "sharing violation"), strings.Contains(msg, "busy"), strings.Contains(msg, "in use"):
		return -fuse.EBUSY
	case strings.Contains(msg, "not empty"), strings.Contains(msg, "directory not empty"):
		return -fuse.ENOTEMPTY
	case strings.Contains(msg, "is a directory"):
		return -fuse.EISDIR
	case strings.Contains(msg, "not a directory"):
		return -fuse.ENOTDIR
	case strings.Contains(msg, "no space"), strings.Contains(msg, "disk full"):
		return -fuse.ENOSPC
	default:
		return -fuse.EIO
	}
}
