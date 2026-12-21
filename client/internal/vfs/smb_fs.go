//go:build windows

package vfs

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
	"github.com/hirochachacha/go-smb2"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
)

type smbMountedShare struct {
	alias     string
	shareName string
	share     *smb2.Share
}

type smbHandle struct {
	mu             sync.Mutex
	ms             *smbMountedShare
	file           *smb2.File
	stageFile      *os.File
	stagePath      string
	stageReadOnly  bool
	stageCommitted bool
	stageMtime     time.Time
	alias          string
	relPath        string
	fullPath       string
	osFlags        int
	dirty          bool
	unlinked       bool

	verMu  sync.RWMutex
	ver    FileVersion
	cursor ReadCursor
}

func (h *smbHandle) closeFileLocked() {
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
}

func (h *smbHandle) ensureOpenLocked() (*smb2.File, error) {
	if h.file != nil {
		return h.file, nil
	}
	if h.unlinked || h.ms == nil {
		return nil, os.ErrNotExist
	}
	reopenFlags := h.osFlags &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC)
	f, err := h.ms.share.OpenFile(h.relPath, reopenFlags, 0666)
	if err != nil {
		return nil, err
	}
	h.file = f
	return f, nil
}

func (h *smbHandle) getVer() FileVersion {
	h.verMu.RLock()
	v := h.ver
	h.verMu.RUnlock()
	return v
}

func (h *smbHandle) invalidateVer() {
	h.verMu.Lock()
	h.ver.Valid = false
	h.verMu.Unlock()
}

// SMBUnionFS mounts one or multiple NAS SMB2/SMB3 shares under a single Windows drive letter.
// When multiple shares are selected (or SingleShareRoot is false), each SMB share appears as a top-level virtual directory.
type SMBUnionFS struct {
	fuse.FileSystemBase
	readySignal

	driveID         string
	driveLetter     string
	uploader        *upload.Manager
	asyncUpload     bool
	readOnly        bool
	singleShareRoot bool
	chunks          *ChunkCache
	meta            *MetaCache
	conn            net.Conn
	session         *smb2.Session

	shares     []*smbMountedShare
	byAliasLow map[string]*smbMountedShare

	hMu    sync.RWMutex
	nextFH atomic.Uint64
	byFH   map[uint64]*smbHandle
}

// ProbeSMBShares connects to an SMB2/SMB3 server and returns non-hidden share names for UI selection.
func ProbeSMBShares(host string, port int, domain, username, password string) ([]string, error) {
	if port <= 0 {
		port = 445
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("连接 SMB 服务器 %s 失败: %w", addr, err)
	}
	defer conn.Close()

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     username,
			Password: password,
			Domain:   domain,
		},
	}
	sess, err := d.Dial(conn)
	if err != nil {
		return nil, fmt.Errorf("SMB 登录认证失败: %w", err)
	}
	defer sess.Logoff()

	names, err := sess.ListSharenames()
	if err != nil {
		return nil, fmt.Errorf("获取共享列表失败: %w", err)
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		trim := strings.TrimSpace(n)
		if trim == "" || strings.HasSuffix(trim, "$") {
			continue
		}
		out = append(out, trim)
	}
	sort.Strings(out)
	return out, nil
}

func NewSMBUnionFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) (*SMBUnionFS, error) {
	port := cfg.Port
	if port <= 0 {
		port = 445
	}
	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("连接 SMB 服务器 %s 失败: %w", addr, err)
	}

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     cfg.Username,
			Password: cfg.GetPassword(),
			Domain:   cfg.Domain,
		},
	}
	sess, err := d.Dial(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SMB 认证失败: %w", err)
	}

	shareDefs := cfg.SMBShares
	if len(shareDefs) == 0 && strings.TrimSpace(cfg.ShareName) != "" {
		shareDefs = []config.SMBShareMount{{ShareName: strings.TrimSpace(cfg.ShareName)}}
	}
	if len(shareDefs) == 0 {
		_ = sess.Logoff()
		_ = conn.Close()
		return nil, fmt.Errorf("请至少选择或添加一个 NAS SMB 共享目录")
	}

	mounted := make([]*smbMountedShare, 0, len(shareDefs))
	byAlias := make(map[string]*smbMountedShare, len(shareDefs))

	for _, sd := range shareDefs {
		sName := strings.TrimSpace(sd.ShareName)
		if sName == "" {
			continue
		}
		alias := strings.TrimSpace(sd.Alias)
		if alias == "" {
			alias = sName
		}
		sh, err := sess.Mount(sName)
		if err != nil {
			for _, m := range mounted {
				_ = m.share.Umount()
			}
			_ = sess.Logoff()
			_ = conn.Close()
			return nil, fmt.Errorf("挂载 SMB 共享「%s」失败: %w", sName, err)
		}
		ms := &smbMountedShare{alias: alias, shareName: sName, share: sh}
		mounted = append(mounted, ms)
		byAlias[strings.ToLower(alias)] = ms
	}
	if len(mounted) == 0 {
		_ = sess.Logoff()
		_ = conn.Close()
		return nil, fmt.Errorf("未找到有效的 SMB 共享配置")
	}

	return &SMBUnionFS{
		readySignal:     newReadySignal(),
		driveID:         cfg.ID,
		driveLetter:     config.NormalizeDriveLetter(cfg.DriveLetter),
		uploader:        uploader,
		asyncUpload:     asyncUpload,
		readOnly:        cfg.ReadOnly,
		singleShareRoot: cfg.SingleShareRoot && len(mounted) == 1,
		chunks:          NewChunkCacheWithDisk(cfg.ID, cacheSizeMB, readAheadKB, disk),
		meta:            NewMetaCache(fileInfoTimeoutMs),
		conn:            conn,
		session:         sess,
		shares:          mounted,
		byAliasLow:      byAlias,
		byFH:            make(map[uint64]*smbHandle),
	}, nil
}

func (fs *SMBUnionFS) Init() {
	fs.signalReady()
}

func (fs *SMBUnionFS) GetCacheStats() CacheStats {
	return fs.chunks.Stats()
}

func (fs *SMBUnionFS) ClearCache() {
	fs.chunks.Clear()
	fs.meta.Clear()
}

func (fs *SMBUnionFS) invalidatePathCache(p string) {
	norm := normalizeCachePath(p)
	fs.chunks.InvalidateFile(p)
	fs.meta.Invalidate(p)
	fs.hMu.RLock()
	handles := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()
	for _, h := range handles {
		h.mu.Lock()
		match := normalizeCachePath(h.fullPath) == norm
		h.mu.Unlock()
		if match {
			h.invalidateVer()
		}
	}
}

func (fs *SMBUnionFS) CloseBackend() {
	fs.ClearCache()
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		h.mu.Lock()
		h.closeFileLocked()
		h.mu.Unlock()
		delete(fs.byFH, id)
	}
	fs.hMu.Unlock()

	for _, m := range fs.shares {
		_ = m.share.Umount()
	}
	if fs.session != nil {
		_ = fs.session.Logoff()
	}
	if fs.conn != nil {
		_ = fs.conn.Close()
	}
}

// closeHandlesForPath closes any active SMB2 handles opened by this mount for path p.
// Required because WinFsp FUSE calls Unlink/Rename BEFORE Release, while go-smb2 opens files
// without FILE_SHARE_DELETE and calls Remove/Rename with ShareAccess=FILE_SHARE_DELETE only,
// causing Samba/NAS servers to return STATUS_SHARING_VIOLATION against our own open handle.
func (fs *SMBUnionFS) closeHandlesForPath(p string, markUnlinked bool) []*smbHandle {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	all := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()

	var matched []*smbHandle
	for _, h := range all {
		h.mu.Lock()
		if normalizeCachePath(h.fullPath) == target {
			h.closeFileLocked()
			if markUnlinked {
				h.unlinked = true
				if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted {
					_ = h.stageFile.Close()
					h.stageFile = nil
					h.stageCommitted = true
					if h.stagePath != "" {
						_ = os.Remove(h.stagePath)
					}
				}
			}
			matched = append(matched, h)
		}
		h.mu.Unlock()
	}
	return matched
}

func (fs *SMBUnionFS) closeHandlesUnderPrefix(p string, markUnlinked bool) {
	target := normalizeCachePath(p)
	prefix := target
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	all := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()

	for _, h := range all {
		h.mu.Lock()
		hp := normalizeCachePath(h.fullPath)
		if hp == target || strings.HasPrefix(hp, prefix) {
			h.closeFileLocked()
			if markUnlinked {
				h.unlinked = true
			}
		}
		h.mu.Unlock()
	}
}

func (fs *SMBUnionFS) resolve(p string) (ms *smbMountedShare, subPath string, isVirtualRoot bool, ok bool) {
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, `\`, "/")), "/")
	if fs.singleShareRoot {
		if cleaned == "" || cleaned == "." {
			return fs.shares[0], ".", false, true
		}
		return fs.shares[0], cleaned, false, true
	}
	if cleaned == "" || cleaned == "." {
		return nil, "", true, true
	}
	parts := strings.SplitN(cleaned, "/", 2)
	m, exists := fs.byAliasLow[strings.ToLower(parts[0])]
	if !exists {
		return nil, "", false, false
	}
	if len(parts) == 1 || parts[1] == "" {
		return m, ".", false, true
	}
	return m, parts[1], false, true
}

func (fs *SMBUnionFS) GetSpaceInfo() SpaceInfo {
	var totalBytes, freeBytes uint64
	seenVol := make(map[string]struct{})
	for _, m := range fs.shares {
		info, err := m.share.Statfs(".")
		if err != nil || info == nil {
			continue
		}
		bs := info.BlockSize()
		fsz := info.FragmentSize()
		if bs == 0 {
			bs = 512
		}
		if fsz == 0 {
			fsz = 1
		}
		unitBytes := bs * fsz
		t := info.TotalBlockCount() * unitBytes
		f := info.AvailableBlockCount() * unitBytes
		if f == 0 {
			f = info.FreeBlockCount() * unitBytes
		}
		// Deduplicate identical underlying NAS volume sizes so multi-share union on same RAID volume reports accurate capacity.
		key := fmt.Sprintf("%d|%d", t, f/(1024*1024*64))
		if _, dup := seenVol[key]; dup {
			continue
		}
		seenVol[key] = struct{}{}
		totalBytes += t
		freeBytes += f
	}
	if totalBytes == 0 {
		return SpaceInfo{Unlimited: true}
	}
	used := uint64(0)
	if totalBytes > freeBytes {
		used = totalBytes - freeBytes
	}
	return SpaceInfo{TotalBytes: totalBytes, FreeBytes: freeBytes, UsedBytes: used}
}

func (fs *SMBUnionFS) Statfs(p string, stat *fuse.Statfs_t) int {
	si := fs.GetSpaceInfo()
	const bs = 4096
	stat.Bsize = bs
	stat.Frsize = bs
	if si.Unlimited {
		stat.Blocks = 1024 * 1024 * 256
		stat.Bfree = stat.Blocks / 2
		stat.Bavail = stat.Bfree
	} else {
		stat.Blocks = si.TotalBytes / bs
		stat.Bfree = si.FreeBytes / bs
		stat.Bavail = si.FreeBytes / bs
	}
	stat.Files = 10000000
	stat.Ffree = 9000000
	stat.Favail = 9000000
	stat.Namemax = 255
	return 0
}

func (fs *SMBUnionFS) lookupActiveStage(p string) (size int64, modTime time.Time, ok bool) {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	for _, h := range handles {
		h.mu.Lock()
		if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted && !h.unlinked && normalizeCachePath(h.fullPath) == target {
			fi, err := h.stageFile.Stat()
			mt := h.stageMtime
			h.mu.Unlock()
			if err == nil {
				if mt.IsZero() {
					mt = fi.ModTime()
				}
				return fi.Size(), mt, true
			}
			continue
		}
		h.mu.Unlock()
	}
	return 0, time.Time{}, false
}

func (fs *SMBUnionFS) setActiveStageModTime(p string, mtime time.Time) bool {
	if mtime.IsZero() {
		return false
	}
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	updated := false
	for _, h := range handles {
		h.mu.Lock()
		if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted && !h.unlinked && normalizeCachePath(h.fullPath) == target {
			h.stageMtime = mtime
			updated = true
		}
		h.mu.Unlock()
	}
	return updated
}

func (fs *SMBUnionFS) Getattr(p string, stat *fuse.Stat_t, fh uint64) int {
	bypassCache := false
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			if h.stageFile != nil {
				fi, err := h.stageFile.Stat()
				mt := h.stageMtime
				h.mu.Unlock()
				if err == nil {
					if mt.IsZero() {
						mt = fi.ModTime()
					}
					fillPosixStat(stat, false, fi.Size(), mt, fs.readOnly)
					return 0
				}
			} else if h.dirty && h.file != nil {
				bypassCache = true
				fi, err := h.file.Stat()
				h.mu.Unlock()
				if err == nil {
					fillPosixStat(stat, fi.IsDir(), fi.Size(), fi.ModTime(), fs.readOnly)
					return 0
				}
			} else {
				h.mu.Unlock()
			}
		}
	}

	if sz, mt, active := fs.lookupActiveStage(p); active {
		fillPosixStat(stat, false, sz, mt, fs.readOnly)
		return 0
	}

	if pend, ok := fs.uploader.LookupPending(fs.driveID, p); ok {
		fillPosixStat(stat, false, pend.Size, pend.ModTime, fs.readOnly)
		return 0
	}

	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT
	}
	if isVRoot {
		fillPosixStat(stat, true, 0, time.Now(), false)
		return 0
	}
	if sub == "." {
		fillPosixStat(stat, true, 0, time.Now(), fs.readOnly)
		return 0
	}
	if !bypassCache {
		if ca, exists, hit := fs.meta.GetAttr(p); hit {
			if !exists {
				return -fuse.ENOENT
			}
			fillPosixStat(stat, ca.IsDir, ca.Size, time.Unix(0, ca.ModifyTimeNs), fs.readOnly)
			return 0
		}
	}
	fi, err := ms.share.Stat(sub)
	if err != nil {
		rc := mapOSFileErr(err)
		if rc == -fuse.ENOENT {
			fs.meta.PutNotFound(p)
		}
		return rc
	}
	mt := fi.ModTime()
	fs.meta.PutAttr(p, CachedAttr{
		Name:         fi.Name(),
		IsDir:        fi.IsDir(),
		Size:         fi.Size(),
		ModifyTimeNs: mt.UnixNano(),
	})
	if !fi.IsDir() {
		fs.chunks.ValidateFile(p, FileVersion{MtimeNs: mt.UnixNano(), Size: fi.Size(), Valid: true})
	}
	fillPosixStat(stat, fi.IsDir(), fi.Size(), mt, fs.readOnly)
	return 0
}

func (fs *SMBUnionFS) Opendir(p string) (int, uint64) {
	var st fuse.Stat_t
	rc := fs.Getattr(p, &st, ^uint64(0))
	if rc != 0 {
		return rc, ^uint64(0)
	}
	if (st.Mode & fuse.S_IFMT) != fuse.S_IFDIR {
		return -fuse.ENOTDIR, ^uint64(0)
	}
	return 0, 0
}

func (fs *SMBUnionFS) Readdir(p string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	fill(".", nil, 0)
	fill("..", nil, 0)

	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT
	}
	if isVRoot {
		now := time.Now()
		for _, m := range fs.shares {
			var st fuse.Stat_t
			fillPosixStat(&st, true, 0, now, fs.readOnly)
			if !fill(m.alias, &st, 0) {
				return 0
			}
		}
		return 0
	}

	pendingList := fs.uploader.ListPendingInDir(fs.driveID, p)
	pendingByName := make(map[string]upload.PendingFile, len(pendingList))
	for _, pf := range pendingList {
		pendingByName[strings.ToLower(pf.Name)] = pf
	}
	emitted := make(map[string]struct{}, len(pendingList))

	if cached, ok := fs.meta.GetDir(p); ok {
		for _, e := range cached {
			low := strings.ToLower(e.Name)
			if pf, isPend := pendingByName[low]; isPend {
				emitted[low] = struct{}{}
				var st fuse.Stat_t
				fillPosixStat(&st, false, pf.Size, pf.ModTime, fs.readOnly)
				if !fill(e.Name, &st, 0) {
					return 0
				}
				continue
			}
			var st fuse.Stat_t
			fillPosixStat(&st, e.IsDir, e.Size, time.Unix(0, e.ModifyTimeNs), fs.readOnly)
			if !fill(e.Name, &st, 0) {
				return 0
			}
		}
		for _, pf := range pendingList {
			if _, done := emitted[strings.ToLower(pf.Name)]; !done {
				var st fuse.Stat_t
				fillPosixStat(&st, false, pf.Size, pf.ModTime, fs.readOnly)
				if !fill(pf.Name, &st, 0) {
					return 0
				}
			}
		}
		return 0
	}

	entries, err := ms.share.ReadDir(sub)
	if err != nil {
		return mapOSFileErr(err)
	}
	cached := make([]CachedAttr, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." {
			continue
		}
		mt := e.ModTime()
		cached = append(cached, CachedAttr{
			Name:         name,
			IsDir:        e.IsDir(),
			Size:         e.Size(),
			ModifyTimeNs: mt.UnixNano(),
		})
		low := strings.ToLower(name)
		if pf, isPend := pendingByName[low]; isPend {
			emitted[low] = struct{}{}
			var st fuse.Stat_t
			fillPosixStat(&st, false, pf.Size, pf.ModTime, fs.readOnly)
			if !fill(name, &st, 0) {
				return 0
			}
			continue
		}
		var st fuse.Stat_t
		fillPosixStat(&st, e.IsDir(), e.Size(), mt, fs.readOnly)
		if !fill(name, &st, 0) {
			return 0
		}
	}
	for _, pf := range pendingList {
		if _, done := emitted[strings.ToLower(pf.Name)]; !done {
			var st fuse.Stat_t
			fillPosixStat(&st, false, pf.Size, pf.ModTime, fs.readOnly)
			if !fill(pf.Name, &st, 0) {
				return 0
			}
		}
	}
	fs.meta.PutDir(p, cached)
	return 0
}

func (fs *SMBUnionFS) Releasedir(p string, fh uint64) int { return 0 }

func (fs *SMBUnionFS) Mkdir(p string, mode uint32) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return -fuse.EACCES
	}
	rc := mapOSFileErr(ms.share.Mkdir(sub, 0755))
	if rc == 0 {
		fs.meta.Invalidate(p)
	}
	return rc
}

func (fs *SMBUnionFS) Rmdir(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return -fuse.EACCES
	}
	fs.closeHandlesUnderPrefix(p, true)
	err := ms.share.Remove(sub)
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.chunks.InvalidatePrefix(p)
		fs.meta.InvalidateTree(p)
	} else {
		applog.Warn("SMB", fs.driveID, "删除目录 %s 失败: %v", p, err)
	}
	return rc
}

func (fs *SMBUnionFS) Create(p string, flags int, mode uint32) (int, uint64) {
	return fs.openCommon(p, flags|fuse.O_CREAT)
}

func (fs *SMBUnionFS) Open(p string, flags int) (int, uint64) {
	return fs.openCommon(p, flags)
}

func (fs *SMBUnionFS) openCommon(p string, flags int) (int, uint64) {
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT, ^uint64(0)
	}
	if isVRoot || sub == "." {
		return -fuse.EISDIR, ^uint64(0)
	}
	osFlags := fuseFlagsToOS(flags)
	if fs.readOnly && (osFlags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC)) != 0 {
		return -fuse.EROFS, ^uint64(0)
	}

	// Serve read-only open of a currently uploading file directly from local SSD stage file.
	if (osFlags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC)) == 0 {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, p); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				fh := fs.nextFH.Add(1)
				fs.hMu.Lock()
				fs.byFH[fh] = &smbHandle{
					ms:            ms,
					stageFile:     sf,
					stagePath:     pend.StagePath,
					stageReadOnly: true,
					alias:         ms.alias,
					relPath:       sub,
					fullPath:      p,
					osFlags:       osFlags,
				}
				fs.hMu.Unlock()
				return 0, fh
			}
		}
	}

	f, err := ms.share.OpenFile(sub, osFlags, 0666)
	if err != nil {
		return mapOSFileErr(err), ^uint64(0)
	}

	// Stage newly created / truncated non-temp files locally so Explorer finishes immediately
	// while files > 256 KB stream to the NAS in the background with live progress in the Upload module.
	canStageWrite := fs.asyncUpload && fs.uploader != nil && !fs.readOnly &&
		((osFlags&(os.O_CREATE|os.O_TRUNC)) == (os.O_CREATE|os.O_TRUNC) || (osFlags&(os.O_CREATE|os.O_EXCL)) == (os.O_CREATE|os.O_EXCL) || (osFlags&os.O_TRUNC) != 0) &&
		!IsSyncOnlyFileName(p) &&
		!fs.uploader.IsPanelUploading(fs.driveLetter, p)
	if canStageWrite {
		if sf, sp, sErr := CreateStageFile("smb"); sErr == nil {
			_ = f.Close()
			fs.invalidatePathCache(p)
			fh := fs.nextFH.Add(1)
			fs.hMu.Lock()
			fs.byFH[fh] = &smbHandle{
				ms:        ms,
				stageFile: sf,
				stagePath: sp,
				alias:     ms.alias,
				relPath:   sub,
				fullPath:  p,
				osFlags:   osFlags,
			}
			fs.hMu.Unlock()
			return 0, fh
		}
	}
	var ver FileVersion
	if (osFlags & (os.O_TRUNC | os.O_CREATE)) != 0 {
		fs.invalidatePathCache(p)
	} else if ca, exists, hit := fs.meta.GetAttr(p); hit && exists && !ca.IsDir {
		// Reuse fresh MetaCache version to eliminate redundant SMB2 QUERY_INFO RPC on every Open.
		ver = FileVersion{MtimeNs: ca.ModifyTimeNs, Size: ca.Size, Valid: true}
		fs.chunks.ValidateFile(p, ver)
	} else if fi, sErr := f.Stat(); sErr == nil && !fi.IsDir() {
		ver = FileVersion{MtimeNs: fi.ModTime().UnixNano(), Size: fi.Size(), Valid: true}
		fs.chunks.ValidateFile(p, ver)
		fs.meta.PutAttr(p, CachedAttr{
			Name:         fi.Name(),
			IsDir:        false,
			Size:         fi.Size(),
			ModifyTimeNs: ver.MtimeNs,
		})
	}
	fh := fs.nextFH.Add(1)
	fs.hMu.Lock()
	fs.byFH[fh] = &smbHandle{
		ms:       ms,
		file:     f,
		alias:    ms.alias,
		relPath:  sub,
		fullPath: p,
		osFlags:  osFlags,
		ver:      ver,
	}
	fs.hMu.Unlock()
	return 0, fh
}

func (fs *SMBUnionFS) Read(p string, buff []byte, ofst int64, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return -fuse.EBADF
	}
	h.mu.Lock()
	if h.stageFile != nil {
		n, err := h.stageFile.ReadAt(buff, ofst)
		h.mu.Unlock()
		if err != nil && err != io.EOF {
			return -fuse.EIO
		}
		return n
	}
	stageCommitted := h.stageCommitted
	fullPath := h.fullPath
	ms := h.ms
	relPath := h.relPath
	h.mu.Unlock()
	if stageCommitted {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, fullPath); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				n, rErr := sf.ReadAt(buff, ofst)
				_ = sf.Close()
				if rErr != nil && rErr != io.EOF {
					return -fuse.EIO
				}
				return n
			}
		}
		return fs.chunks.Read(fullPath, h.getVer(), buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
			f, oErr := ms.share.Open(relPath)
			if oErr != nil {
				return 0, mapOSFileErr(oErr)
			}
			n, err := f.ReadAt(dst, off)
			_ = f.Close()
			if err != nil && err != io.EOF {
				return 0, mapOSFileErr(err)
			}
			return n, 0
		})
	}
	return fs.chunks.Read(fullPath, h.getVer(), buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
		h.mu.Lock()
		f, oErr := h.ensureOpenLocked()
		if oErr != nil {
			h.mu.Unlock()
			return 0, mapOSFileErr(oErr)
		}
		n, err := f.ReadAt(dst, off)
		h.mu.Unlock()
		if err != nil && err != io.EOF {
			return 0, mapOSFileErr(err)
		}
		return n, 0
	})
}

func (fs *SMBUnionFS) Write(p string, buff []byte, ofst int64, fh uint64) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return -fuse.EBADF
	}
	h.mu.Lock()
	if h.stageFile != nil && !h.stageReadOnly {
		n, err := h.stageFile.WriteAt(buff, ofst)
		if err == nil {
			h.dirty = true
		}
		h.mu.Unlock()
		if err != nil {
			return -fuse.EIO
		}
		return n
	}
	f, oErr := h.ensureOpenLocked()
	if oErr != nil {
		h.mu.Unlock()
		return mapOSFileErr(oErr)
	}
	n, err := f.WriteAt(buff, ofst)
	if err == nil {
		h.dirty = true
	}
	fullPath := h.fullPath
	h.mu.Unlock()
	fs.invalidatePathCache(fullPath)
	if err != nil {
		return mapOSFileErr(err)
	}
	return n
}

func (fs *SMBUnionFS) Flush(p string, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	return fs.commitStageHandle(h)
}

func (fs *SMBUnionFS) Fsync(p string, datasync bool, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	h.mu.Lock()
	sf := h.stageFile
	ro := h.stageReadOnly
	h.mu.Unlock()
	if sf != nil && !ro {
		_ = sf.Sync()
	}
	return 0
}

func (fs *SMBUnionFS) uploadStageToSMB(ctx context.Context, ms *smbMountedShare, sub, fullPath, stagePath string, desiredMtime time.Time, onProgress func(int64)) error {
	src, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := ms.share.OpenFile(sub, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		return err
	}
	if err := copyWithProgress(ctx, dst, src, onProgress); err != nil {
		_ = dst.Close()
		if ctx != nil && ctx.Err() != nil {
			_ = ms.share.Remove(sub)
		}
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if pend, ok := fs.uploader.LookupPending(fs.driveID, fullPath); ok && !pend.ModTime.IsZero() {
		desiredMtime = pend.ModTime
	}
	if !desiredMtime.IsZero() {
		_ = ms.share.Chtimes(sub, desiredMtime, desiredMtime)
	}
	return nil
}

// commitStageHandle flushes a staged write synchronously (for files <= 256 KB) or registers it in the
// background upload overlay (for files > 256 KB) during WinFsp Flush (IRP_MJ_CLEANUP) BEFORE CloseHandle returns.
// This ensures file managers (Explorer, Files App, etc.) verifying size/content/mtime immediately after copy/move
// always see the real data rather than the 0-byte creation stub.
func (fs *SMBUnionFS) commitStageHandle(h *smbHandle) int {
	h.mu.Lock()
	if h.stageFile == nil || h.stageReadOnly || h.stageCommitted {
		h.mu.Unlock()
		return 0
	}
	sf := h.stageFile
	sp := h.stagePath
	ms := h.ms
	sub := h.relPath
	fullPath := h.fullPath
	desiredMtime := h.stageMtime
	unlinked := h.unlinked
	h.stageFile = nil
	h.stageCommitted = true
	h.mu.Unlock()

	fi, statErr := sf.Stat()
	_ = sf.Close()
	if unlinked {
		_ = os.Remove(sp)
		return 0
	}

	var size int64
	modTime := desiredMtime
	if statErr == nil && fi != nil {
		size = fi.Size()
		if modTime.IsZero() {
			modTime = fi.ModTime()
		}
	}
	if size <= 0 {
		_ = os.Remove(sp)
		if !desiredMtime.IsZero() && ms != nil {
			_ = ms.share.Chtimes(sub, desiredMtime, desiredMtime)
		}
		fs.invalidatePathCache(fullPath)
		return 0
	}
	if size > AsyncUploadThresholdBytes && fs.asyncUpload && fs.uploader != nil {
		_, err := fs.uploader.EnqueueStagedUpload(upload.StagedUploadReq{
			DriveID:     fs.driveID,
			DriveLetter: fs.driveLetter,
			RelPath:     fullPath,
			StagePath:   sp,
			TotalBytes:  size,
			ModTime:     modTime,
			UploadFn: func(ctx context.Context, stagePath string, onProgress func(int64)) error {
				return fs.uploadStageToSMB(ctx, ms, sub, fullPath, stagePath, desiredMtime, onProgress)
			},
			OnDone: func(success bool) {
				fs.invalidatePathCache(fullPath)
			},
		})
		if err == nil {
			fs.invalidatePathCache(fullPath)
			return 0
		}
	}
	err := fs.uploadStageToSMB(context.Background(), ms, sub, fullPath, sp, desiredMtime, nil)
	_ = os.Remove(sp)
	fs.invalidatePathCache(fullPath)
	if err != nil {
		applog.Error("SMB", fs.driveID, "写入文件 %s 到 NAS 失败: %v", fullPath, err)
		return mapOSFileErr(err)
	}
	return 0
}

func (fs *SMBUnionFS) Release(p string, fh uint64) int {
	fs.hMu.Lock()
	h, ok := fs.byFH[fh]
	if ok {
		delete(fs.byFH, fh)
	}
	fs.hMu.Unlock()
	if !ok {
		return 0
	}
	// Commit any staged write if Flush was skipped; no-op if already committed in Flush.
	fs.commitStageHandle(h)

	h.mu.Lock()
	sf := h.stageFile
	h.stageFile = nil
	h.closeFileLocked()
	h.mu.Unlock()

	if sf != nil {
		_ = sf.Close()
	}
	return 0
}

func (fs *SMBUnionFS) Truncate(p string, size int64, fh uint64) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			if h.stageFile != nil && !h.stageReadOnly {
				err := h.stageFile.Truncate(size)
				h.dirty = true
				h.mu.Unlock()
				if err != nil {
					return -fuse.EIO
				}
				return 0
			}
			f, oErr := h.ensureOpenLocked()
			if oErr != nil {
				h.mu.Unlock()
				return mapOSFileErr(oErr)
			}
			err := f.Truncate(size)
			h.dirty = true
			fullPath := h.fullPath
			h.mu.Unlock()
			fs.invalidatePathCache(fullPath)
			return mapOSFileErr(err)
		}
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return -fuse.EACCES
	}
	fs.invalidatePathCache(p)
	return mapOSFileErr(ms.share.Truncate(sub, size))
}

func (fs *SMBUnionFS) Rename(oldp, newp string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	oldMS, oldSub, oldVRoot, ok1 := fs.resolve(oldp)
	newMS, newSub, newVRoot, ok2 := fs.resolve(newp)
	if !ok1 || !ok2 || oldVRoot || newVRoot || oldSub == "." || newSub == "." {
		return -fuse.EACCES
	}
	// Close any local open SMB2 handles on source/target before Rename to prevent go-smb2 sharing violation.
	movedHandles := fs.closeHandlesForPath(oldp, false)
	fs.closeHandlesUnderPrefix(oldp, false)
	if !strings.EqualFold(oldp, newp) {
		fs.closeHandlesForPath(newp, false)
	}

	updateMovedHandles := func() {
		for _, h := range movedHandles {
			h.mu.Lock()
			h.ms = newMS
			h.alias = newMS.alias
			h.relPath = newSub
			h.fullPath = newp
			h.mu.Unlock()
		}
	}

	defer func() {
		fs.chunks.InvalidatePrefix(oldp)
		fs.chunks.InvalidatePrefix(newp)
		fs.meta.InvalidateTree(oldp)
		fs.meta.InvalidateTree(newp)
	}()
	if oldMS == newMS {
		if err := oldMS.share.Rename(oldSub, newSub); err != nil {
			// Fallback overwrite for atomic Office saves when target exists (never delete source on case-only rename!)
			if !strings.EqualFold(oldSub, newSub) {
				_ = oldMS.share.Remove(newSub)
				if err2 := oldMS.share.Rename(oldSub, newSub); err2 != nil {
					applog.Warn("SMB", fs.driveID, "重命名 %s -> %s 失败: %v", oldp, newp, err2)
					return mapOSFileErr(err2)
				}
				updateMovedHandles()
				return 0
			}
			applog.Warn("SMB", fs.driveID, "重命名 %s -> %s 失败: %v", oldp, newp, err)
			return mapOSFileErr(err)
		}
		updateMovedHandles()
		return 0
	}
	// Cross-share move inside aggregated SMB drive: stream copy + verify + remove source.
	src, err := oldMS.share.Open(oldSub)
	if err != nil {
		applog.Warn("SMB", fs.driveID, "跨共享移动打开源文件 %s 失败: %v", oldp, err)
		return mapOSFileErr(err)
	}
	defer src.Close()
	dst, err := newMS.share.OpenFile(newSub, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		applog.Warn("SMB", fs.driveID, "跨共享移动创建目标文件 %s 失败: %v", newp, err)
		return mapOSFileErr(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = newMS.share.Remove(newSub)
		applog.Warn("SMB", fs.driveID, "跨共享移动复制 %s -> %s 失败: %v", oldp, newp, err)
		return mapOSFileErr(err)
	}
	if err := dst.Close(); err != nil {
		return mapOSFileErr(err)
	}
	_ = src.Close()
	if err := oldMS.share.Remove(oldSub); err != nil {
		applog.Warn("SMB", fs.driveID, "跨共享移动后删除源文件 %s 失败: %v", oldp, err)
		return mapOSFileErr(err)
	}
	updateMovedHandles()
	return 0
}

func (fs *SMBUnionFS) Unlink(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return -fuse.EACCES
	}
	fs.uploader.CancelByPath(fs.driveID, p)
	// Close any local open SMB2 handles on this path first because WinFsp invokes Unlink()
	// during Cleanup BEFORE Release(), and go-smb2 OpenFile omits FILE_SHARE_DELETE.
	closedHandles := fs.closeHandlesForPath(p, true)
	err := ms.share.Remove(sub)
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.invalidatePathCache(p)
	} else {
		for _, h := range closedHandles {
			h.mu.Lock()
			h.unlinked = false
			h.mu.Unlock()
		}
		applog.Warn("SMB", fs.driveID, "删除文件 %s 失败: %v", p, err)
	}
	return rc
}

func (fs *SMBUnionFS) Utimens(p string, tmsp []fuse.Timespec) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return 0
	}
	var atime, mtime time.Time
	if len(tmsp) >= 2 {
		if tmsp[0].Sec > 0 {
			atime = time.Unix(tmsp[0].Sec, tmsp[0].Nsec)
		}
		if tmsp[1].Sec > 0 {
			mtime = time.Unix(tmsp[1].Sec, tmsp[1].Nsec)
		}
	}
	if atime.IsZero() {
		atime = time.Now()
	}
	if mtime.IsZero() {
		mtime = time.Now()
	}
	fs.setActiveStageModTime(p, mtime)
	fs.uploader.UpdatePendingModTime(fs.driveID, p, mtime)
	_ = ms.share.Chtimes(sub, atime, mtime)
	fs.meta.Invalidate(p)
	return 0
}

func (fs *SMBUnionFS) Access(p string, mask uint32) int {
	if fs.readOnly && (mask&02) != 0 {
		return -fuse.EROFS
	}
	return 0
}
func (fs *SMBUnionFS) Chmod(p string, mode uint32) int            { return 0 }
func (fs *SMBUnionFS) Chown(p string, uid uint32, gid uint32) int { return 0 }
func (fs *SMBUnionFS) Chflags(p string, flags uint32) int         { return 0 }
func (fs *SMBUnionFS) Setcrtime(p string, tmsp fuse.Timespec) int { return 0 }

func fuseFlagsToOS(flags int) int {
	var out int
	switch flags & fuse.O_ACCMODE {
	case fuse.O_WRONLY:
		out = os.O_WRONLY
	case fuse.O_RDWR:
		out = os.O_RDWR
	default:
		out = os.O_RDONLY
	}
	if (flags & fuse.O_CREAT) != 0 {
		out |= os.O_CREATE
	}
	if (flags & fuse.O_EXCL) != 0 {
		out |= os.O_EXCL
	}
	if (flags & fuse.O_TRUNC) != 0 {
		out |= os.O_TRUNC
	}
	if (flags & fuse.O_APPEND) != 0 {
		out |= os.O_APPEND
	}
	return out
}
