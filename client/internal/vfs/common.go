//go:build windows

package vfs

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
)

// SpaceInfo represents live capacity metrics rendered on each drive card.
type SpaceInfo struct {
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
	Unlimited  bool   `json:"unlimited"`
}

// MountableFS is implemented by every protocol filesystem (LanDrive, SMB, SFTP, WebDAV).
type MountableFS interface {
	fuse.FileSystemInterface
	ReadyChan() <-chan struct{}
	GetSpaceInfo() SpaceInfo
	GetCacheStats() CacheStats
	ClearCache()
	HealthCheck() error
	CloseBackend()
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

// mountFuseHost mounts any MountableFS on driveLetter and waits for the real WinFsp Init() signal before returning.
// When volumePrefix is non-empty (e.g. `\192.168.1.10\NAS`), WinFsp registers the mount as a Windows Network Drive
// (\Device\WinFsp.Net / DRIVE_REMOTE) so Windows Search Indexer, Defender, and Explorer stop background-scanning it.
// If onUnexpectedExit is provided, it is invoked when host.Mount returns after successful initialization.
func mountFuseHost(fsImpl MountableFS, driveLetter, volName, volumePrefix string, fileInfoTimeoutMs int, onUnexpectedExit func()) (*fuse.FileSystemHost, error) {
	st := EnsureWinFspEnv()
	if !st.Installed {
		return nil, fmt.Errorf("未检测到 WinFsp 驱动，请先安装或修复 WinFsp")
	}
	if IsDriveLetterInUse(driveLetter) {
		return nil, fmt.Errorf("盘符 %s 已被系统占用，请选择其他空闲盘符", driveLetter)
	}

	if fileInfoTimeoutMs < 0 {
		fileInfoTimeoutMs = 0
	}
	dirTimeoutMs := fileInfoTimeoutMs

	host := fuse.NewFileSystemHost(fsImpl)
	host.SetCapReaddirPlus(true)
	host.SetCapCaseInsensitive(true)

	safeVol := strings.ReplaceAll(volName, ",", " ")
	if len([]rune(safeVol)) > 32 {
		safeVol = string([]rune(safeVol)[:32])
	}
	mountOpts := []string{
		"-o", "uid=-1",
		"-o", "gid=-1",
		"-o", fmt.Sprintf("FileInfoTimeout=%d", fileInfoTimeoutMs),
		"-o", fmt.Sprintf("DirInfoTimeout=%d", dirTimeoutMs),
		"-o", "VolumeInfoTimeout=2000",
		"-o", "ThreadCount=16",
		"-o", fmt.Sprintf("volname=%s", safeVol),
		"-o", "fsname=LanDrive",
	}
	if strings.TrimSpace(volumePrefix) != "" {
		// Pre-register clean _LabelFromReg so Explorer/Files App hide "(\\landrive)" from the very first refresh.
		SetNetworkDriveFriendlyLabel(volumePrefix, safeVol)
		// Pass as standalone --VolumePrefix=\Server\Share so spaces/commas/Chinese names are preserved verbatim in WinFsp FUSE.
		mountOpts = append(mountOpts, "--VolumePrefix="+volumePrefix)
	}

	mountErrCh := make(chan error, 1)
	var initializedMu sync.Mutex
	initialized := false
	go func() {
		ok := host.Mount(driveLetter, mountOpts)
		initializedMu.Lock()
		wasInit := initialized
		initializedMu.Unlock()
		if !wasInit {
			if !ok {
				mountErrCh <- fmt.Errorf("WinFsp 挂载盘符 %s 失败（请检查 WinFsp 服务状态或盘符是否冲突）", driveLetter)
			} else {
				mountErrCh <- fmt.Errorf("WinFsp 挂载盘符 %s 提前退出", driveLetter)
			}
			return
		}
		if onUnexpectedExit != nil {
			onUnexpectedExit()
		}
	}()

	select {
	case mErr := <-mountErrCh:
		return nil, mErr
	case <-fsImpl.ReadyChan():
		initializedMu.Lock()
		initialized = true
		initializedMu.Unlock()
		// Wait until the kernel DosDevice symlink is genuinely reachable before broadcasting to Explorer.
		rootPath := driveLetter + `\`
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(rootPath); err == nil {
				break
			}
			time.Sleep(80 * time.Millisecond)
		}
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
		return host, nil
	case <-time.After(12 * time.Second):
		_ = host.Unmount()
		return nil, fmt.Errorf("WinFsp 挂载盘符 %s 超时（12秒），请尝试点击选项中的「修复 WinFsp 驱动」", driveLetter)
	}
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
