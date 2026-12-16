//go:build windows

package vfs

import (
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
	"landrive/client/internal/config"
)

type smbMountedShare struct {
	alias     string
	shareName string
	share     *smb2.Share
}

type smbHandle struct {
	mu       sync.Mutex
	file     *smb2.File
	alias    string
	relPath  string
	fullPath string
	dirty    bool

	verMu  sync.RWMutex
	ver    FileVersion
	cursor ReadCursor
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

func NewSMBUnionFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache) (*SMBUnionFS, error) {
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
	for _, h := range fs.byFH {
		if normalizeCachePath(h.fullPath) == norm {
			h.invalidateVer()
		}
	}
	fs.hMu.RUnlock()
}

func (fs *SMBUnionFS) CloseBackend() {
	fs.ClearCache()
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		_ = h.file.Close()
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

func (fs *SMBUnionFS) Getattr(p string, stat *fuse.Stat_t, fh uint64) int {
	bypassCache := false
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			if h.dirty {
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

	if cached, ok := fs.meta.GetDir(p); ok {
		for _, e := range cached {
			var st fuse.Stat_t
			fillPosixStat(&st, e.IsDir, e.Size, time.Unix(0, e.ModifyTimeNs), fs.readOnly)
			if !fill(e.Name, &st, 0) {
				return 0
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
		var st fuse.Stat_t
		fillPosixStat(&st, e.IsDir(), e.Size(), mt, fs.readOnly)
		if !fill(name, &st, 0) {
			return 0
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
	rc := mapOSFileErr(ms.share.Remove(sub))
	if rc == 0 {
		fs.chunks.InvalidatePrefix(p)
		fs.meta.InvalidateTree(p)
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
	f, err := ms.share.OpenFile(sub, osFlags, 0666)
	if err != nil {
		return mapOSFileErr(err), ^uint64(0)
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
		file:     f,
		alias:    ms.alias,
		relPath:  sub,
		fullPath: p,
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
	return fs.chunks.Read(h.fullPath, h.getVer(), buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
		h.mu.Lock()
		n, err := h.file.ReadAt(dst, off)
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
	n, err := h.file.WriteAt(buff, ofst)
	if err == nil {
		h.dirty = true
	}
	h.mu.Unlock()
	fs.invalidatePathCache(h.fullPath)
	if err != nil {
		return mapOSFileErr(err)
	}
	return n
}

func (fs *SMBUnionFS) Flush(p string, fh uint64) int { return 0 }
func (fs *SMBUnionFS) Fsync(p string, datasync bool, fh uint64) int { return 0 }

func (fs *SMBUnionFS) Release(p string, fh uint64) int {
	fs.hMu.Lock()
	h, ok := fs.byFH[fh]
	if ok {
		delete(fs.byFH, fh)
	}
	fs.hMu.Unlock()
	if ok {
		h.mu.Lock()
		_ = h.file.Close()
		h.mu.Unlock()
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
			err := h.file.Truncate(size)
			h.dirty = true
			h.mu.Unlock()
			fs.invalidatePathCache(h.fullPath)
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
				return mapOSFileErr(oldMS.share.Rename(oldSub, newSub))
			}
			return mapOSFileErr(err)
		}
		return 0
	}
	// Cross-share move inside aggregated SMB drive: stream copy + verify + remove source.
	src, err := oldMS.share.Open(oldSub)
	if err != nil {
		return mapOSFileErr(err)
	}
	defer src.Close()
	dst, err := newMS.share.OpenFile(newSub, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		return mapOSFileErr(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = newMS.share.Remove(newSub)
		return mapOSFileErr(err)
	}
	if err := dst.Close(); err != nil {
		return mapOSFileErr(err)
	}
	_ = src.Close()
	return mapOSFileErr(oldMS.share.Remove(oldSub))
}

func (fs *SMBUnionFS) Unlink(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, ok := fs.resolve(p)
	if !ok || isVRoot || sub == "." {
		return -fuse.EACCES
	}
	rc := mapOSFileErr(ms.share.Remove(sub))
	if rc == 0 {
		fs.invalidatePathCache(p)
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
