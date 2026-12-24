//go:build windows

package vfs

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/winfsp/cgofuse/fuse"
	"landrive/client/internal/applog"
	"landrive/client/internal/transport"
	"landrive/client/internal/upload"
	"landrive/shared/protocol"
)

type localHandle struct {
	remoteID uint64
	relPath  string
	flags    int
	dirty    atomic.Bool
	revoked  atomic.Bool

	stageMu        sync.Mutex
	stageFile      *os.File
	stagePath      string
	stageReadOnly  bool
	stageCommitted bool
	stageMtime     time.Time
	unlinked       bool

	verMu  sync.RWMutex
	ver    FileVersion
	cursor ReadCursor
}

func (lh *localHandle) getVer() FileVersion {
	lh.verMu.RLock()
	v := lh.ver
	lh.verMu.RUnlock()
	return v
}

func (lh *localHandle) invalidateVer() {
	lh.verMu.Lock()
	lh.ver.Valid = false
	lh.verMu.Unlock()
}

var _ fuse.FileSystemGetpath = (*LanDriveFS)(nil)

// LanDriveFS implements cgofuse/WinFsp FileSystemInterface with cross-handle 64KB chunk caching,
// short-TTL metadata/negative caching, on-demand flush, and native Windows sharing locks.
type LanDriveFS struct {
	fuse.FileSystemBase
	readySignal

	driveID     string
	driveLetter string
	uploader    *upload.Manager
	asyncUpload bool

	chunks *ChunkCache
	meta   *MetaCache

	sessMu sync.RWMutex
	sess   *transport.Session

	hMu          sync.RWMutex
	nextFH       atomic.Uint64
	byFH         map[uint64]*localHandle
	byRemote     map[uint64]uint64
	stageCommits stageCommitTracker

	spaceMu sync.RWMutex
	space   SpaceInfo
}

func NewLanDriveFS(driveKey, driveLetter string, sess *transport.Session, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) *LanDriveFS {
	return &LanDriveFS{
		readySignal: newReadySignal(),
		driveID:     driveKey,
		driveLetter: driveLetter,
		uploader:    uploader,
		asyncUpload: asyncUpload,
		chunks:      NewChunkCacheWithDisk(driveKey, cacheSizeMB, readAheadKB, disk),
		meta:        NewMetaCache(fileInfoTimeoutMs),
		sess:        sess,
		byFH:        make(map[uint64]*localHandle),
		byRemote:    make(map[uint64]uint64),
	}
}

func (fs *LanDriveFS) Init() {
	fs.signalReady()
}

func (fs *LanDriveFS) GetCacheStats() CacheStats {
	return fs.chunks.Stats()
}

func (fs *LanDriveFS) ClearCache() {
	fs.chunks.Clear()
	fs.meta.Clear()
}

func (fs *LanDriveFS) HealthCheck() error {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return fmt.Errorf("LanDrive 会话已断开")
	}
	var resp protocol.HeartbeatResp
	if err := sess.CallJSON(protocol.OpHeartbeat, protocol.HeartbeatReq{
		ClientTimeUnixMs: time.Now().UnixMilli(),
	}, &resp); err != nil {
		return err
	}
	return nil
}

func (fs *LanDriveFS) CloseBackend() {
	fs.ClearCache()
	sess := fs.getSession()
	if sess != nil {
		sess.Close()
	}
}

func (fs *LanDriveFS) GetSpaceInfo() SpaceInfo {
	sess := fs.getSession()
	if sess != nil && !sess.IsClosed() {
		var resp protocol.StatFSResp
		if err := sess.CallJSON(protocol.OpStatFS, protocol.StatFSReq{}, &resp); err == nil && resp.Code == protocol.ErrOK {
			used := uint64(0)
			if resp.TotalBytes > resp.FreeBytes {
				used = resp.TotalBytes - resp.FreeBytes
			}
			si := SpaceInfo{
				TotalBytes: resp.TotalBytes,
				FreeBytes:  resp.AvailBytes,
				UsedBytes:  used,
			}
			fs.spaceMu.Lock()
			fs.space = si
			fs.spaceMu.Unlock()
			return si
		}
	}
	fs.spaceMu.RLock()
	defer fs.spaceMu.RUnlock()
	return fs.space
}

func (fs *LanDriveFS) SwapSession(newSess *transport.Session) {
	fs.sessMu.Lock()
	fs.sess = newSess
	fs.sessMu.Unlock()

	fs.ClearCache()
	fs.hMu.Lock()
	for _, lh := range fs.byFH {
		lh.revoked.Store(true)
		lh.invalidateVer()
	}
	fs.byRemote = make(map[uint64]uint64)
	fs.hMu.Unlock()
}

func (fs *LanDriveFS) getSession() *transport.Session {
	fs.sessMu.RLock()
	defer fs.sessMu.RUnlock()
	return fs.sess
}

// MarkHandleRevoked handles OP_HANDLE_REVOKED (0xF0) pushed when an admin clicks Force Unlock.
func (fs *LanDriveFS) MarkHandleRevoked(remoteID uint64, relPath, reason string) {
	fs.hMu.RLock()
	fh, ok := fs.byRemote[remoteID]
	var lh *localHandle
	if ok {
		lh = fs.byFH[fh]
	}
	fs.hMu.RUnlock()
	if lh != nil {
		lh.revoked.Store(true)
		lh.invalidateVer()
		log.Printf("[WARN] handle #%d (%s) revoked by server: %s", remoteID, relPath, reason)
	}
	fs.chunks.InvalidateFile(relPath)
	fs.meta.Invalidate(relPath)
}

func (fs *LanDriveFS) invalidatePathCache(path string) {
	norm := normalizeCachePath(path)
	fs.chunks.InvalidateFile(path)
	fs.meta.Invalidate(path)
	fs.hMu.RLock()
	for _, lh := range fs.byFH {
		if normalizeCachePath(lh.relPath) == norm {
			lh.invalidateVer()
		}
	}
	fs.hMu.RUnlock()
}

func (fs *LanDriveFS) closeLocalHandlesForPrefix(sess *transport.Session, targetPath string) int {
	norm := normalizeCachePath(targetPath)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	var remoteIDs []uint64
	fs.hMu.Lock()
	for _, lh := range fs.byFH {
		hp := normalizeCachePath(lh.relPath)
		if hp == norm || strings.HasPrefix(hp, prefix) {
			if lh.remoteID != 0 {
				remoteIDs = append(remoteIDs, lh.remoteID)
				delete(fs.byRemote, lh.remoteID)
				lh.remoteID = 0
				lh.revoked.Store(true)
			}
			lh.invalidateVer()
		}
	}
	fs.hMu.Unlock()

	if sess != nil && !sess.IsClosed() {
		for _, rid := range remoteIDs {
			var cr protocol.CloseResp
			_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: rid}, &cr)
		}
	}
	return len(remoteIDs)
}

func (fs *LanDriveFS) updateMovedHandlePaths(oldpath, newpath string) {
	oldNorm := normalizeCachePath(oldpath)
	oldPrefix := oldNorm
	if !strings.HasSuffix(oldPrefix, "/") {
		oldPrefix += "/"
	}
	fs.hMu.Lock()
	for _, lh := range fs.byFH {
		lh.stageMu.Lock()
		hp := normalizeCachePath(lh.relPath)
		if hp == oldNorm {
			lh.relPath = newpath
			lh.invalidateVer()
		} else if strings.HasPrefix(hp, oldPrefix) {
			normNew := strings.TrimRight(strings.ReplaceAll(newpath, `\`, "/"), "/")
			normOld := strings.TrimRight(strings.ReplaceAll(oldpath, `\`, "/"), "/")
			normCur := strings.ReplaceAll(lh.relPath, `\`, "/")
			if len(normCur) >= len(normOld) {
				lh.relPath = normNew + normCur[len(normOld):]
			}
			lh.invalidateVer()
		}
		lh.stageMu.Unlock()
	}
	fs.hMu.Unlock()
}

func (fs *LanDriveFS) flushActiveStageForPath(p string) {
	norm := normalizeCachePath(p)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	var targets []*localHandle
	for _, lh := range fs.byFH {
		lh.stageMu.Lock()
		hp := normalizeCachePath(lh.relPath)
		hasStage := lh.stageFile != nil && !lh.stageReadOnly && !lh.stageCommitted && !lh.unlinked
		lh.stageMu.Unlock()
		if hasStage && (hp == norm || strings.HasPrefix(hp, prefix)) {
			targets = append(targets, lh)
		}
	}
	fs.hMu.RUnlock()
	for _, lh := range targets {
		_ = fs.commitStageHandle(lh)
	}
	fs.stageCommits.WaitPrefix(p)
}

func (fs *LanDriveFS) markStageUnlinkedForPath(p string) {
	norm := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*localHandle, 0, len(fs.byFH))
	for _, lh := range fs.byFH {
		handles = append(handles, lh)
	}
	fs.hMu.RUnlock()
	for _, lh := range handles {
		lh.stageMu.Lock()
		if normalizeCachePath(lh.relPath) == norm {
			lh.unlinked = true
			if lh.stageFile != nil && !lh.stageReadOnly && !lh.stageCommitted {
				sf := lh.stageFile
				sp := lh.stagePath
				lh.stageFile = nil
				lh.stageCommitted = true
				lh.stageMu.Unlock()
				_ = sf.Close()
				if sp != "" {
					_ = os.Remove(sp)
				}
				continue
			}
		}
		lh.stageMu.Unlock()
	}
}

func (fs *LanDriveFS) invalidatePrefixCache(path string) {
	norm := normalizeCachePath(path)
	prefix := norm + "/"
	fs.chunks.InvalidatePrefix(path)
	fs.meta.InvalidateTree(path)
	fs.hMu.RLock()
	for _, lh := range fs.byFH {
		p := normalizeCachePath(lh.relPath)
		if p == norm || len(p) > len(prefix) && p[:len(prefix)] == prefix {
			lh.invalidateVer()
		}
	}
	fs.hMu.RUnlock()
}

func protoAttrToCached(a *protocol.AttrEntry) CachedAttr {
	return CachedAttr{
		Name:           a.Name,
		IsDir:          a.IsDir,
		Size:           a.Size,
		Attributes:     a.Attributes,
		CreationTimeNs: a.CreationTimeNs,
		AccessTimeNs:   a.AccessTimeNs,
		ModifyTimeNs:   a.ModifyTimeNs,
		ChangeTimeNs:   a.ChangeTimeNs,
		AllocationSize: a.AllocationSize,
		IndexNumber:    a.IndexNumber,
	}
}

func cachedToProtoAttr(c *CachedAttr) protocol.AttrEntry {
	return protocol.AttrEntry{
		Name:           c.Name,
		IsDir:          c.IsDir,
		Size:           c.Size,
		Attributes:     c.Attributes,
		CreationTimeNs: c.CreationTimeNs,
		AccessTimeNs:   c.AccessTimeNs,
		ModifyTimeNs:   c.ModifyTimeNs,
		ChangeTimeNs:   c.ChangeTimeNs,
		AllocationSize: c.AllocationSize,
		IndexNumber:    c.IndexNumber,
	}
}

func (fs *LanDriveFS) Statfs(path string, stat *fuse.Statfs_t) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.StatFSResp
	if err := sess.CallJSON(protocol.OpStatFS, protocol.StatFSReq{}, &resp); err != nil {
		return -fuse.EIO
	}
	if resp.Code != protocol.ErrOK {
		return mapProtoErr(resp.Code)
	}
	used := uint64(0)
	if resp.TotalBytes > resp.FreeBytes {
		used = resp.TotalBytes - resp.FreeBytes
	}
	fs.spaceMu.Lock()
	fs.space = SpaceInfo{TotalBytes: resp.TotalBytes, FreeBytes: resp.AvailBytes, UsedBytes: used}
	fs.spaceMu.Unlock()

	const blockSize = 4096
	stat.Bsize = blockSize
	stat.Frsize = blockSize
	stat.Blocks = resp.TotalBytes / blockSize
	stat.Bfree = resp.FreeBytes / blockSize
	stat.Bavail = resp.AvailBytes / blockSize
	stat.Files = 10000000
	stat.Ffree = 9000000
	stat.Favail = 9000000
	stat.Namemax = 255
	return 0
}

func (fs *LanDriveFS) lookupActiveStage(p string) (size int64, modTime time.Time, ok bool) {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*localHandle, 0, len(fs.byFH))
	for _, lh := range fs.byFH {
		handles = append(handles, lh)
	}
	fs.hMu.RUnlock()

	for _, lh := range handles {
		lh.stageMu.Lock()
		if lh.stageFile != nil && !lh.stageReadOnly && !lh.stageCommitted && normalizeCachePath(lh.relPath) == target {
			fi, err := lh.stageFile.Stat()
			mt := lh.stageMtime
			lh.stageMu.Unlock()
			if err == nil {
				if mt.IsZero() {
					mt = fi.ModTime()
				}
				return fi.Size(), mt, true
			}
			continue
		}
		lh.stageMu.Unlock()
	}
	return 0, time.Time{}, false
}

func (fs *LanDriveFS) setActiveStageModTime(p string, mtime time.Time) bool {
	if mtime.IsZero() {
		return false
	}
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*localHandle, 0, len(fs.byFH))
	for _, lh := range fs.byFH {
		handles = append(handles, lh)
	}
	fs.hMu.RUnlock()

	updated := false
	for _, lh := range handles {
		lh.stageMu.Lock()
		if lh.stageFile != nil && !lh.stageReadOnly && !lh.stageCommitted && normalizeCachePath(lh.relPath) == target {
			lh.stageMtime = mtime
			updated = true
		}
		lh.stageMu.Unlock()
	}
	return updated
}

func (fs *LanDriveFS) Getattr(path string, stat *fuse.Stat_t, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	readOnlyShare := sess.AccessLevel == protocol.AccessLevelReadOnly

	var remoteID uint64
	bypassCache := false
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		lh, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok && !lh.revoked.Load() {
			lh.stageMu.Lock()
			if lh.stageFile != nil {
				fi, sErr := lh.stageFile.Stat()
				mt := lh.stageMtime
				lh.stageMu.Unlock()
				if sErr == nil {
					if mt.IsZero() {
						mt = fi.ModTime()
					}
					fillPosixStat(stat, false, fi.Size(), mt, readOnlyShare)
					return 0
				}
			} else {
				lh.stageMu.Unlock()
			}
			remoteID = lh.remoteID
			if lh.dirty.Load() {
				bypassCache = true
			}
		}
	}

	if sz, mt, active := fs.lookupActiveStage(path); active {
		fillPosixStat(stat, false, sz, mt, readOnlyShare)
		return 0
	}

	if pend, ok := fs.uploader.LookupPending(fs.driveID, path); ok {
		fillPosixStat(stat, false, pend.Size, pend.ModTime, readOnlyShare)
		return 0
	}

	if !bypassCache {
		if ca, exists, hit := fs.meta.GetAttr(path); hit {
			if !exists {
				return -fuse.ENOENT
			}
			pa := cachedToProtoAttr(&ca)
			fillStat(stat, &pa, readOnlyShare)
			return 0
		}
	}

	var resp protocol.GetAttrResp
	err := sess.CallJSON(protocol.OpGetAttr, protocol.GetAttrReq{
		RelPath:  path,
		HandleID: remoteID,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	if resp.Code != protocol.ErrOK {
		if resp.Code == protocol.ErrNotFound {
			fs.meta.PutNotFound(path)
		}
		return mapProtoErr(resp.Code)
	}
	if !bypassCache {
		fs.meta.PutAttr(path, protoAttrToCached(&resp.Attr))
		if !resp.Attr.IsDir {
			fs.chunks.ValidateFile(path, FileVersion{
				MtimeNs: resp.Attr.ModifyTimeNs,
				Size:    resp.Attr.Size,
				Valid:   true,
			})
		}
	}
	fillStat(stat, &resp.Attr, readOnlyShare)
	return 0
}

func (fs *LanDriveFS) Getpath(p string, fh uint64) (int, string) {
	cleaned := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return 0, "/"
	}

	listDir := func(parentPath string) ([]string, bool) {
		pendingList := fs.uploader.ListPendingInDir(fs.driveID, parentPath)

		if cached, hit := fs.meta.GetDir(parentPath); hit {
			names := make([]string, 0, len(cached)+len(pendingList))
			for _, e := range cached {
				if e.Name != "" {
					names = append(names, e.Name)
				}
			}
			for _, pf := range pendingList {
				if pf.Name != "" {
					names = append(names, pf.Name)
				}
			}
			return names, true
		}

		sess := fs.getSession()
		if sess == nil || sess.IsClosed() {
			if len(pendingList) > 0 {
				names := make([]string, 0, len(pendingList))
				for _, pf := range pendingList {
					if pf.Name != "" {
						names = append(names, pf.Name)
					}
				}
				return names, true
			}
			return nil, false
		}

		var allEntries []CachedAttr
		var names []string
		offset := 0
		for {
			var resp protocol.ReadDirResp
			err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
				RelPath: parentPath,
				Offset:  offset,
				Limit:   500,
			}, &resp)
			if err != nil || resp.Code != protocol.ErrOK {
				if len(pendingList) > 0 {
					pnames := make([]string, 0, len(pendingList))
					for _, pf := range pendingList {
						if pf.Name != "" {
							pnames = append(pnames, pf.Name)
						}
					}
					return pnames, true
				}
				return nil, false
			}
			for i := range resp.Entries {
				e := &resp.Entries[i]
				if e.Name == "" || e.Name == "." || e.Name == ".." {
					continue
				}
				allEntries = append(allEntries, protoAttrToCached(e))
				names = append(names, e.Name)
			}
			if !resp.HasMore || len(resp.Entries) == 0 {
				break
			}
			offset = resp.NextOffset
		}
		fs.meta.PutDir(parentPath, allEntries)
		for _, pf := range pendingList {
			if pf.Name != "" {
				names = append(names, pf.Name)
			}
		}
		return names, true
	}

	return 0, resolveRealCasePath(cleaned, listDir)
}

func (fs *LanDriveFS) Opendir(path string) (int, uint64) {
	var st fuse.Stat_t
	rc := fs.Getattr(path, &st, ^uint64(0))
	if rc != 0 {
		return rc, ^uint64(0)
	}
	if (st.Mode & fuse.S_IFMT) != fuse.S_IFDIR {
		return -fuse.ENOTDIR, ^uint64(0)
	}
	return 0, 0
}

func (fs *LanDriveFS) Readdir(path string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	readOnlyShare := sess.AccessLevel == protocol.AccessLevelReadOnly

	fill(".", nil, 0)
	fill("..", nil, 0)

	pendingList := fs.uploader.ListPendingInDir(fs.driveID, path)
	pendingByName := make(map[string]upload.PendingFile, len(pendingList))
	for _, p := range pendingList {
		pendingByName[strings.ToLower(p.Name)] = p
	}
	emitted := make(map[string]struct{}, len(pendingList))

	if cached, ok := fs.meta.GetDir(path); ok {
		for i := range cached {
			pa := cachedToProtoAttr(&cached[i])
			low := strings.ToLower(pa.Name)
			if pf, isPend := pendingByName[low]; isPend {
				emitted[low] = struct{}{}
				var st fuse.Stat_t
				fillPosixStat(&st, false, pf.Size, pf.ModTime, readOnlyShare)
				if !fill(pa.Name, &st, 0) {
					return 0
				}
				continue
			}
			var st fuse.Stat_t
			fillStat(&st, &pa, readOnlyShare)
			if !fill(pa.Name, &st, 0) {
				return 0
			}
		}
		for _, pf := range pendingList {
			if _, done := emitted[strings.ToLower(pf.Name)]; !done {
				var st fuse.Stat_t
				fillPosixStat(&st, false, pf.Size, pf.ModTime, readOnlyShare)
				if !fill(pf.Name, &st, 0) {
					return 0
				}
			}
		}
		return 0
	}

	var allEntries []CachedAttr
	offset := 0
	for {
		var resp protocol.ReadDirResp
		err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
			RelPath: path,
			Offset:  offset,
			Limit:   500,
		}, &resp)
		if err != nil {
			applog.Warn("LANDRIVE", fs.driveID, "列出目录 %s 通信失败: %v", path, err)
			return -fuse.EIO
		}
		if resp.Code != protocol.ErrOK {
			applog.Warn("LANDRIVE", fs.driveID, "列出目录 %s 服务端返回错误 code=%d %s", path, resp.Code, resp.Message)
			return mapProtoErr(resp.Code)
		}
		for i := range resp.Entries {
			allEntries = append(allEntries, protoAttrToCached(&resp.Entries[i]))
			low := strings.ToLower(resp.Entries[i].Name)
			if pf, isPend := pendingByName[low]; isPend {
				emitted[low] = struct{}{}
				var st fuse.Stat_t
				fillPosixStat(&st, false, pf.Size, pf.ModTime, readOnlyShare)
				if !fill(resp.Entries[i].Name, &st, 0) {
					return 0
				}
				continue
			}
			var st fuse.Stat_t
			fillStat(&st, &resp.Entries[i], readOnlyShare)
			if !fill(resp.Entries[i].Name, &st, 0) {
				return 0
			}
		}
		if !resp.HasMore || len(resp.Entries) == 0 {
			break
		}
		offset = resp.NextOffset
	}
	for _, pf := range pendingList {
		if _, done := emitted[strings.ToLower(pf.Name)]; !done {
			var st fuse.Stat_t
			fillPosixStat(&st, false, pf.Size, pf.ModTime, readOnlyShare)
			if !fill(pf.Name, &st, 0) {
				return 0
			}
		}
	}
	fs.meta.PutDir(path, allEntries)
	return 0
}

func (fs *LanDriveFS) Releasedir(path string, fh uint64) int {
	return 0
}

func (fs *LanDriveFS) Mkdir(path string, mode uint32) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.MkdirRmdirResp
	if err := sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: path, IsRmdir: false}, &resp); err != nil {
		return -fuse.EIO
	}
	if resp.Code == protocol.ErrOK {
		fs.meta.Invalidate(path)
	}
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Rmdir(path string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.MkdirRmdirResp
	if err := sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: path, IsRmdir: true}, &resp); err != nil {
		applog.Warn("LANDRIVE", fs.driveID, "删除目录 %s 通信失败: %v", path, err)
		return -fuse.EIO
	}
	if resp.Code == protocol.ErrSharingViolation || resp.Code == protocol.ErrPermissionDenied {
		if fs.closeLocalHandlesForPrefix(sess, path) > 0 {
			_ = sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: path, IsRmdir: true}, &resp)
		}
	}
	if resp.Code == protocol.ErrOK {
		fs.invalidatePrefixCache(path)
	} else {
		applog.Warn("LANDRIVE", fs.driveID, "删除目录 %s 失败 (code=%d %s)", path, resp.Code, resp.Message)
	}
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Create(path string, flags int, mode uint32) (int, uint64) {
	return fs.openCommon(path, flags|fuse.O_CREAT, mode)
}

func (fs *LanDriveFS) Open(path string, flags int) (int, uint64) {
	return fs.openCommon(path, flags, 0666)
}

func (fs *LanDriveFS) openCommon(path string, flags int, mode uint32) (int, uint64) {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO, ^uint64(0)
	}

	access, shareMode, disposition := translateOpenFlags(flags)
	attrs := protocol.FileAttrNormal
	if (mode & 0222) == 0 {
		attrs = protocol.FileAttrReadonly
	}

	// If opening a file currently queued/uploading in background for reading, serve directly from local stage file!
	if (flags&fuse.O_ACCMODE) == fuse.O_RDONLY && (flags&(fuse.O_CREAT|fuse.O_TRUNC)) == 0 {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, path); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				fh := fs.nextFH.Add(1)
				lh := &localHandle{
					relPath:       path,
					flags:         flags,
					stageFile:     sf,
					stagePath:     pend.StagePath,
					stageReadOnly: true,
				}
				fs.hMu.Lock()
				fs.byFH[fh] = lh
				fs.hMu.Unlock()
				return 0, fh
			}
		}
	}

	var resp protocol.OpenCreateResp
	err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
		RelPath:             path,
		DesiredAccess:       access,
		ShareMode:           shareMode,
		CreationDisposition: disposition,
		Attributes:          attrs,
	}, &resp)
	if err != nil {
		return -fuse.EIO, ^uint64(0)
	}
	if resp.Code != protocol.ErrOK {
		return mapProtoErr(resp.Code), ^uint64(0)
	}

	// For newly created or truncated non-temp files, stage writes locally on SSD so Explorer completes rapidly
	// while files > 256 KB stream to the server in the background with real-time progress in the Upload module.
	canStageWrite := fs.asyncUpload && fs.uploader != nil &&
		sess.AccessLevel != protocol.AccessLevelReadOnly &&
		(disposition == protocol.CreateNew || disposition == protocol.CreateAlways || disposition == protocol.TruncateExisting) &&
		!IsSyncOnlyFileName(path) &&
		!fs.uploader.IsPanelUploading(fs.driveLetter, path)
	if canStageWrite {
		if sf, sp, sErr := CreateStageFile("ld"); sErr == nil {
			var closeResp protocol.CloseResp
			_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: resp.HandleID}, &closeResp)
			fs.invalidatePathCache(path)
			fh := fs.nextFH.Add(1)
			lh := &localHandle{
				relPath:   path,
				flags:     flags,
				stageFile: sf,
				stagePath: sp,
			}
			fs.hMu.Lock()
			fs.byFH[fh] = lh
			fs.hMu.Unlock()
			return 0, fh
		}
	}

	ver := FileVersion{
		MtimeNs: resp.Attr.ModifyTimeNs,
		Size:    resp.Attr.Size,
		Valid:   !resp.Attr.IsDir,
	}
	mutatingOpen := (flags&fuse.O_TRUNC) != 0 ||
		disposition == protocol.CreateNew ||
		disposition == protocol.CreateAlways ||
		disposition == protocol.TruncateExisting
	if mutatingOpen {
		fs.invalidatePathCache(path)
		ver.Valid = false
	} else {
		fs.chunks.ValidateFile(path, ver)
		fs.meta.PutAttr(path, protoAttrToCached(&resp.Attr))
	}

	fh := fs.nextFH.Add(1)
	lh := &localHandle{
		remoteID: resp.HandleID,
		relPath:  path,
		flags:    flags,
		ver:      ver,
	}
	fs.hMu.Lock()
	fs.byFH[fh] = lh
	fs.byRemote[resp.HandleID] = fh
	fs.hMu.Unlock()
	return 0, fh
}

func (fs *LanDriveFS) Read(path string, buff []byte, ofst int64, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	lh, rc := fs.lookupFH(fh)
	if rc != 0 {
		return rc
	}
	lh.stageMu.Lock()
	if lh.stageFile != nil {
		n, err := lh.stageFile.ReadAt(buff, ofst)
		lh.stageMu.Unlock()
		if err != nil && err != io.EOF {
			return -fuse.EIO
		}
		return n
	}
	stageCommitted := lh.stageCommitted
	lh.stageMu.Unlock()
	if stageCommitted {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, lh.relPath); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				n, rErr := sf.ReadAt(buff, ofst)
				_ = sf.Close()
				if rErr != nil && rErr != io.EOF {
					return -fuse.EIO
				}
				return n
			}
		}
		if lh.remoteID == 0 {
			return fs.chunks.Read(lh.relPath, lh.getVer(), buff, ofst, &lh.cursor, func(dst []byte, off int64) (int, int) {
				var oResp protocol.OpenCreateResp
				if err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
					RelPath:             lh.relPath,
					DesiredAccess:       protocol.AccessGenericRead,
					ShareMode:           protocol.ShareRead | protocol.ShareWrite | protocol.ShareDelete,
					CreationDisposition: protocol.OpenExisting,
				}, &oResp); err != nil {
					return 0, -fuse.EIO
				}
				if oResp.Code != protocol.ErrOK {
					return 0, mapProtoErr(oResp.Code)
				}
				n, code, err := sess.ReadAt(oResp.HandleID, dst, off)
				var cResp protocol.CloseResp
				_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: oResp.HandleID}, &cResp)
				if err != nil {
					return 0, -fuse.EIO
				}
				if code != protocol.ErrOK {
					return 0, mapProtoErr(code)
				}
				return n, 0
			})
		}
	}

	return fs.chunks.Read(lh.relPath, lh.getVer(), buff, ofst, &lh.cursor, func(dst []byte, off int64) (int, int) {
		n, code, err := sess.ReadAt(lh.remoteID, dst, off)
		if err != nil {
			return 0, -fuse.EIO
		}
		if code != protocol.ErrOK {
			return 0, mapProtoErr(code)
		}
		return n, 0
	})
}

func (fs *LanDriveFS) Write(path string, buff []byte, ofst int64, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	lh, rc := fs.lookupFH(fh)
	if rc != 0 {
		return rc
	}
	lh.stageMu.Lock()
	if lh.stageFile != nil && !lh.stageReadOnly {
		n, err := lh.stageFile.WriteAt(buff, ofst)
		lh.stageMu.Unlock()
		if err != nil {
			return -fuse.EIO
		}
		lh.dirty.Store(true)
		return n
	}
	lh.stageMu.Unlock()

	n, code, err := sess.WriteAt(lh.remoteID, buff, ofst)
	if err != nil {
		return -fuse.EIO
	}
	if code != protocol.ErrOK {
		return mapProtoErr(code)
	}
	lh.dirty.Store(true)
	fs.invalidatePathCache(path)
	return n
}

func (fs *LanDriveFS) Flush(path string, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	lh, rc := fs.lookupFH(fh)
	if rc != 0 {
		return rc
	}
	lh.stageMu.Lock()
	isStaged := lh.stageFile != nil || lh.stageCommitted
	lh.stageMu.Unlock()
	if isStaged {
		return fs.commitStageHandle(lh)
	}
	// Only call remote FlushFileBuffers when writes or truncates actually occurred on this handle.
	if (lh.flags&fuse.O_ACCMODE) == fuse.O_RDONLY || !lh.dirty.Swap(false) {
		return 0
	}
	var resp protocol.FlushResp
	if err := sess.CallJSON(protocol.OpFlush, protocol.FlushReq{HandleID: lh.remoteID}, &resp); err != nil {
		return -fuse.EIO
	}
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Fsync(path string, datasync bool, fh uint64) int {
	lh, rc := fs.lookupFH(fh)
	if rc != 0 {
		return rc
	}
	lh.stageMu.Lock()
	sf := lh.stageFile
	ro := lh.stageReadOnly
	committed := lh.stageCommitted
	lh.stageMu.Unlock()
	if sf != nil {
		if !ro {
			_ = sf.Sync()
		}
		return 0
	}
	if committed {
		return 0
	}
	return fs.Flush(path, fh)
}

func (fs *LanDriveFS) uploadStageToServer(ctx context.Context, relPath, stagePath string, desiredMtime time.Time, onProgress func(written int64)) error {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return fmt.Errorf("LanDrive 连接已断开")
	}
	src, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer src.Close()

	var resp protocol.OpenCreateResp
	if err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
		RelPath:             relPath,
		DesiredAccess:       protocol.AccessGenericWrite,
		ShareMode:           protocol.ShareRead | protocol.ShareDelete,
		CreationDisposition: protocol.CreateAlways,
		Attributes:          protocol.FileAttrNormal,
	}, &resp); err != nil {
		return err
	}
	if resp.Code != protocol.ErrOK {
		return fmt.Errorf("服务端打开目标文件失败 (code=%d)", resp.Code)
	}
	remoteID := resp.HandleID
	closeRemote := func() {
		var cr protocol.CloseResp
		_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: remoteID}, &cr)
	}

	buf := make([]byte, 256*1024)
	var offset int64
	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				closeRemote()
				var ur protocol.UnlinkResp
				_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: relPath}, &ur)
				return ctx.Err()
			default:
			}
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			written := 0
			for written < nr {
				n, code, wErr := sess.WriteAt(remoteID, buf[written:nr], offset)
				if wErr != nil {
					closeRemote()
					return wErr
				}
				if code != protocol.ErrOK {
					closeRemote()
					return fmt.Errorf("服务端写入失败 (code=%d)", code)
				}
				written += n
				offset += int64(n)
				if onProgress != nil {
					onProgress(offset)
				}
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			closeRemote()
			return rErr
		}
	}

	var fr protocol.FlushResp
	_ = sess.CallJSON(protocol.OpFlush, protocol.FlushReq{HandleID: remoteID}, &fr)
	closeRemote()
	if pend, ok := fs.uploader.LookupPending(fs.driveID, relPath); ok && !pend.ModTime.IsZero() {
		desiredMtime = pend.ModTime
	}
	if !desiredMtime.IsZero() {
		mtNs := desiredMtime.UnixNano()
		var stResp protocol.SetTimesResp
		_ = sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
			RelPath:      relPath,
			AccessTimeNs: mtNs,
			ModifyTimeNs: mtNs,
		}, &stResp)
	}
	return nil
}

func (fs *LanDriveFS) commitStageHandle(lh *localHandle) int {
	lh.stageMu.Lock()
	if lh.stageFile == nil || lh.stageReadOnly || lh.stageCommitted {
		lh.stageMu.Unlock()
		return 0
	}
	sf := lh.stageFile
	sp := lh.stagePath
	rel := lh.relPath
	desiredMtime := lh.stageMtime
	unlinked := lh.unlinked
	lh.stageFile = nil
	lh.stageCommitted = true
	var finishCommit func()
	if !unlinked {
		finishCommit = fs.stageCommits.Begin(rel)
	}
	lh.stageMu.Unlock()
	if finishCommit != nil {
		defer finishCommit()
	}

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
		if !desiredMtime.IsZero() {
			if sess := fs.getSession(); sess != nil && !sess.IsClosed() {
				mtNs := desiredMtime.UnixNano()
				var stResp protocol.SetTimesResp
				_ = sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
					RelPath:      rel,
					AccessTimeNs: mtNs,
					ModifyTimeNs: mtNs,
				}, &stResp)
			}
		}
		fs.invalidatePathCache(rel)
		return 0
	}
	if size > AsyncUploadThresholdBytes && fs.asyncUpload && fs.uploader != nil {
		_, err := fs.uploader.EnqueueStagedUpload(upload.StagedUploadReq{
			DriveID:     fs.driveID,
			DriveLetter: fs.driveLetter,
			RelPath:     rel,
			StagePath:   sp,
			TotalBytes:  size,
			ModTime:     modTime,
			UploadFn: func(ctx context.Context, targetRel, stagePath string, onProgress func(int64)) error {
				return fs.uploadStageToServer(ctx, targetRel, stagePath, desiredMtime, onProgress)
			},
			OnDone: func(targetRel string, success bool) {
				fs.invalidatePathCache(targetRel)
			},
		})
		if err == nil {
			fs.invalidatePathCache(rel)
			return 0
		}
	}
	// Small files (<= 256 KB) or fallback: flush synchronously before CloseHandle returns.
	err := fs.uploadStageToServer(context.Background(), rel, sp, desiredMtime, nil)
	_ = os.Remove(sp)
	fs.invalidatePathCache(rel)
	if err != nil {
		applog.Error("LANDRIVE", fs.driveID, "同步上传文件 %s 失败: %v", rel, err)
		return -fuse.EIO
	}
	return 0
}

func (fs *LanDriveFS) Release(path string, fh uint64) int {
	fs.hMu.RLock()
	lh, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}

	// Commit staged writes BEFORE removing fh from byFH so concurrent Rename/Unlink always sees this handle.
	fs.commitStageHandle(lh)

	fs.hMu.Lock()
	if cur, exists := fs.byFH[fh]; exists && cur == lh {
		delete(fs.byFH, fh)
		if lh.remoteID != 0 {
			delete(fs.byRemote, lh.remoteID)
		}
	}
	fs.hMu.Unlock()

	lh.stageMu.Lock()
	sf := lh.stageFile
	committed := lh.stageCommitted
	lh.stageFile = nil
	lh.stageMu.Unlock()

	if sf != nil {
		_ = sf.Close()
		return 0
	}
	if committed {
		return 0
	}

	if lh.revoked.Load() {
		return 0
	}
	if lh.dirty.Load() {
		fs.invalidatePathCache(lh.relPath)
	}

	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return 0
	}
	var resp protocol.CloseResp
	_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: lh.remoteID}, &resp)
	return 0
}

func (fs *LanDriveFS) Truncate(path string, size int64, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var remoteID uint64
	if fh != ^uint64(0) && fh != 0 {
		lh, rc := fs.lookupFH(fh)
		if rc != 0 {
			return rc
		}
		lh.stageMu.Lock()
		if lh.stageFile != nil && !lh.stageReadOnly {
			err := lh.stageFile.Truncate(size)
			lh.stageMu.Unlock()
			if err != nil {
				return -fuse.EIO
			}
			lh.dirty.Store(true)
			return 0
		}
		lh.stageMu.Unlock()
		remoteID = lh.remoteID
		lh.dirty.Store(true)
	}
	var resp protocol.TruncateResp
	err := sess.CallJSON(protocol.OpTruncate, protocol.TruncateReq{
		RelPath:  path,
		HandleID: remoteID,
		Size:     size,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	fs.invalidatePathCache(path)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Rename(oldpath string, newpath string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		applog.Warn("LANDRIVE", fs.driveID, "重命名 %s -> %s 失败: 会话已断开", oldpath, newpath)
		return -fuse.EIO
	}
	// Ensure any active or in-flight staged writes on oldpath finish committing before remote Rename.
	fs.flushActiveStageForPath(oldpath)
	renamedPend, wasRunning := fs.uploader.RenamePending(fs.driveID, oldpath, newpath, fs.driveLetter)
	if wasRunning {
		// Give the cancelled upload worker a brief moment to release its remote handle on oldpath.
		time.Sleep(80 * time.Millisecond)
	}
	var resp protocol.RenameResp
	err := sess.CallJSON(protocol.OpRename, protocol.RenameReq{
		OldPath:         oldpath,
		NewPath:         newpath,
		ReplaceExisting: true,
	}, &resp)
	if err != nil {
		if renamedPend {
			fs.uploader.RenamePending(fs.driveID, newpath, oldpath, fs.driveLetter)
		}
		applog.Warn("LANDRIVE", fs.driveID, "重命名 %s -> %s 通信失败: %v", oldpath, newpath, err)
		return -fuse.EIO
	}
	if resp.Code == protocol.ErrSharingViolation || resp.Code == protocol.ErrPermissionDenied {
		// Windows Cache Manager may still hold a lingering open handle from this same client (delayed Release);
		// closing our own cached handles under oldpath/newpath allows NTFS MoveFileExW on files & folders to succeed.
		closed := fs.closeLocalHandlesForPrefix(sess, oldpath)
		if !strings.EqualFold(oldpath, newpath) {
			closed += fs.closeLocalHandlesForPrefix(sess, newpath)
		}
		if closed > 0 || wasRunning {
			if wasRunning {
				time.Sleep(120 * time.Millisecond)
			}
			if err2 := sess.CallJSON(protocol.OpRename, protocol.RenameReq{
				OldPath:         oldpath,
				NewPath:         newpath,
				ReplaceExisting: true,
			}, &resp); err2 != nil {
				if renamedPend {
					fs.uploader.RenamePending(fs.driveID, newpath, oldpath, fs.driveLetter)
				}
				applog.Warn("LANDRIVE", fs.driveID, "重命名重试 %s -> %s 通信失败: %v", oldpath, newpath, err2)
				return -fuse.EIO
			}
		}
	}
	fs.invalidatePrefixCache(oldpath)
	fs.invalidatePrefixCache(newpath)
	if resp.Code != protocol.ErrOK {
		if renamedPend && resp.Code != protocol.ErrNotFound {
			fs.uploader.RenamePending(fs.driveID, newpath, oldpath, fs.driveLetter)
		}
		if renamedPend && resp.Code == protocol.ErrNotFound {
			// Stub was already removed by cancelled worker; pending upload will create newpath cleanly.
			fs.updateMovedHandlePaths(oldpath, newpath)
			return 0
		}
		applog.Warn("LANDRIVE", fs.driveID, "重命名 %s -> %s 失败 (code=%d %s)", oldpath, newpath, resp.Code, resp.Message)
	} else {
		fs.updateMovedHandlePaths(oldpath, newpath)
	}
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Unlink(path string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		applog.Warn("LANDRIVE", fs.driveID, "删除文件 %s 失败: 会话已断开", path)
		return -fuse.EIO
	}
	fs.markStageUnlinkedForPath(path)
	fs.uploader.CancelByPath(fs.driveID, path)
	fs.stageCommits.Wait(path)
	var resp protocol.UnlinkResp
	if err := sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: path}, &resp); err != nil {
		applog.Warn("LANDRIVE", fs.driveID, "删除文件 %s 通信失败: %v", path, err)
		return -fuse.EIO
	}
	if resp.Code == protocol.ErrSharingViolation || resp.Code == protocol.ErrPermissionDenied {
		if fs.closeLocalHandlesForPrefix(sess, path) > 0 {
			_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: path}, &resp)
		}
	}
	fs.invalidatePathCache(path)
	if resp.Code != protocol.ErrOK {
		applog.Warn("LANDRIVE", fs.driveID, "删除文件 %s 失败 (code=%d %s)", path, resp.Code, resp.Message)
	}
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Utimens(path string, tmsp []fuse.Timespec) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var atimeNs, mtimeNs int64
	if len(tmsp) >= 2 {
		if tmsp[0].Sec > 0 {
			atimeNs = tmsp[0].Sec*1e9 + tmsp[0].Nsec
		}
		if tmsp[1].Sec > 0 {
			mtimeNs = tmsp[1].Sec*1e9 + tmsp[1].Nsec
			mt := time.Unix(0, mtimeNs)
			fs.setActiveStageModTime(path, mt)
			fs.uploader.UpdatePendingModTime(fs.driveID, path, mt)
		}
	}
	var resp protocol.SetTimesResp
	err := sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
		RelPath:      path,
		AccessTimeNs: atimeNs,
		ModifyTimeNs: mtimeNs,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	fs.meta.Invalidate(path)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Setcrtime(path string, tmsp fuse.Timespec) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	ctimeNs := tmsp.Sec*1e9 + tmsp.Nsec
	var resp protocol.SetTimesResp
	err := sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
		RelPath:        path,
		CreationTimeNs: ctimeNs,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	fs.meta.Invalidate(path)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Chflags(path string, flags uint32) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var attrs uint32
	if (flags & fuse.UF_READONLY) != 0 {
		attrs |= protocol.FileAttrReadonly
	}
	if (flags & fuse.UF_HIDDEN) != 0 {
		attrs |= protocol.FileAttrHidden
	}
	if (flags & fuse.UF_SYSTEM) != 0 {
		attrs |= protocol.FileAttrSystem
	}
	if (flags & fuse.UF_ARCHIVE) != 0 {
		attrs |= protocol.FileAttrArchive
	}
	if attrs == 0 {
		attrs = protocol.FileAttrNormal
	}
	var resp protocol.SetTimesResp
	err := sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
		RelPath:       path,
		Attributes:    attrs,
		SetAttributes: true,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	fs.meta.Invalidate(path)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Access(path string, mask uint32) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly && (mask&02) != 0 {
		return -fuse.EROFS
	}
	return 0
}

func (fs *LanDriveFS) Chmod(path string, mode uint32) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return -fuse.EROFS
	}
	return 0
}

func (fs *LanDriveFS) Chown(path string, uid uint32, gid uint32) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return -fuse.EROFS
	}
	return 0
}

func (fs *LanDriveFS) lookupFH(fh uint64) (*localHandle, int) {
	fs.hMu.RLock()
	lh, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok || lh.revoked.Load() {
		return nil, -fuse.EBADF
	}
	return lh, 0
}

func translateOpenFlags(flags int) (desiredAccess, shareMode, creationDisposition uint32) {
	switch flags & fuse.O_ACCMODE {
	case fuse.O_WRONLY:
		desiredAccess = protocol.AccessGenericWrite
		shareMode = protocol.ShareRead | protocol.ShareDelete
	case fuse.O_RDWR:
		desiredAccess = protocol.AccessGenericRead | protocol.AccessGenericWrite
		shareMode = protocol.ShareRead | protocol.ShareDelete
	default:
		desiredAccess = protocol.AccessGenericRead
		shareMode = protocol.ShareRead | protocol.ShareWrite | protocol.ShareDelete
	}

	hasCreat := (flags & fuse.O_CREAT) != 0
	hasExcl := (flags & fuse.O_EXCL) != 0
	hasTrunc := (flags & fuse.O_TRUNC) != 0

	switch {
	case hasCreat && hasExcl:
		creationDisposition = protocol.CreateNew
	case hasCreat && hasTrunc:
		creationDisposition = protocol.CreateAlways
	case hasCreat:
		creationDisposition = protocol.OpenAlways
	case hasTrunc:
		creationDisposition = protocol.TruncateExisting
	default:
		creationDisposition = protocol.OpenExisting
	}
	return desiredAccess, shareMode, creationDisposition
}

func fillStat(st *fuse.Stat_t, attr *protocol.AttrEntry, forceReadOnly bool) {
	if attr.IsDir {
		if forceReadOnly {
			st.Mode = fuse.S_IFDIR | 0555
		} else {
			st.Mode = fuse.S_IFDIR | 0777
		}
		st.Nlink = 2
	} else {
		isRO := forceReadOnly || (attr.Attributes&protocol.FileAttrReadonly) != 0
		if isRO {
			st.Mode = fuse.S_IFREG | 0444
		} else {
			st.Mode = fuse.S_IFREG | 0777
		}
		st.Nlink = 1
		st.Size = attr.Size
	}

	if !attr.IsDir && (attr.Attributes&protocol.FileAttrReadonly) != 0 {
		st.Flags |= fuse.UF_READONLY
	}
	if (attr.Attributes & protocol.FileAttrHidden) != 0 {
		st.Flags |= fuse.UF_HIDDEN
	}
	if (attr.Attributes & protocol.FileAttrSystem) != 0 {
		st.Flags |= fuse.UF_SYSTEM
	}
	if (attr.Attributes & protocol.FileAttrArchive) != 0 {
		st.Flags |= fuse.UF_ARCHIVE
	}

	st.Blksize = 65536
	st.Blocks = (st.Size + 511) / 512
	if attr.CreationTimeNs > 0 {
		st.Birthtim = fuse.NewTimespec(time.Unix(0, attr.CreationTimeNs))
	}
	if attr.AccessTimeNs > 0 {
		st.Atim = fuse.NewTimespec(time.Unix(0, attr.AccessTimeNs))
	}
	if attr.ModifyTimeNs > 0 {
		st.Mtim = fuse.NewTimespec(time.Unix(0, attr.ModifyTimeNs))
		st.Ctim = st.Mtim
	}
}

func mapProtoErr(code protocol.ErrCode) int {
	switch code {
	case protocol.ErrOK:
		return 0
	case protocol.ErrAuthFailed, protocol.ErrPermissionDenied:
		return -fuse.EACCES
	case protocol.ErrReadOnlyShare:
		return -fuse.EROFS
	case protocol.ErrNotFound:
		return -fuse.ENOENT
	case protocol.ErrAlreadyExists:
		return -fuse.EEXIST
	case protocol.ErrSharingViolation:
		return -fuse.EBUSY
	case protocol.ErrNotDir:
		return -fuse.ENOTDIR
	case protocol.ErrIsDir:
		return -fuse.EISDIR
	case protocol.ErrDirNotEmpty:
		return -fuse.ENOTEMPTY
	case protocol.ErrDiskFull:
		return -fuse.ENOSPC
	case protocol.ErrInvalidHandle, protocol.ErrHandleRevoked:
		return -fuse.EBADF
	case protocol.ErrInvalidPath, protocol.ErrInvalidArg:
		return -fuse.EINVAL
	case protocol.ErrNotSupported:
		return -fuse.ENOSYS
	default:
		return -fuse.EIO
	}
}
