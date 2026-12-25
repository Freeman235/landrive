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

	"landrive/client/internal/applog"
	"landrive/client/internal/transport"
	"landrive/client/internal/upload"
	"landrive/client/internal/winfspnative"
	"landrive/shared/protocol"
)

const (
	winAttrReadonly  uint32 = 0x00000001
	winAttrDirectory uint32 = 0x00000010
	winAttrNormal    uint32 = 0x00000080
	winAttrInvalid   uint32 = 0xFFFFFFFF

	winWriteAccessMask uint32 = 0x500D0116
	ntStripNonACLMask  uint32 = 0x010C0000 // ACCESS_SYSTEM_SECURITY | WRITE_OWNER | WRITE_DAC

	uploadPipelineChunkBytes = int(protocol.MaxChunkSize) // 1 MB aligned with server MaxChunkSize
	uploadPipelineWorkers    = 4
	readPrefetchBytes        = 1024 * 1024 // 1 MB async sequential lookahead
)

var (
	_ winfspnative.NativeFS = (*LanDriveNativeFS)(nil)
	_ MountBackend          = (*LanDriveNativeFS)(nil)
	_ lanDriveController    = (*LanDriveNativeFS)(nil)
)

type nativeHandle struct {
	remoteID      uint64
	relPath       string
	isDir         bool
	desiredAccess uint32
	shareMode     uint32
	deleteOnClose atomic.Bool
	dirty         atomic.Bool
	revoked       atomic.Bool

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

	prefetching       atomic.Bool
	lastPrefetchBlock atomic.Int64

	attrMu   sync.RWMutex
	lastAttr protocol.AttrEntry
}

func (nh *nativeHandle) getVer() FileVersion {
	nh.verMu.RLock()
	v := nh.ver
	nh.verMu.RUnlock()
	return v
}

func (nh *nativeHandle) invalidateVer() {
	nh.verMu.Lock()
	nh.ver.Valid = false
	nh.verMu.Unlock()
}

func (nh *nativeHandle) setLastAttr(a protocol.AttrEntry) {
	nh.attrMu.Lock()
	nh.lastAttr = a
	nh.attrMu.Unlock()
}

func (nh *nativeHandle) getLastAttr() protocol.AttrEntry {
	nh.attrMu.RLock()
	a := nh.lastAttr
	nh.attrMu.RUnlock()
	return a
}

// LanDriveNativeFS implements winfspnative.NativeFS directly over WinFsp's C ABI (zero CGO, zero POSIX translation),
// reusing ChunkCache, MetaCache, DiskCache, UploadStage, and bidirectional lock conflict push notifications.
type LanDriveNativeFS struct {
	driveID     string
	driveLetter string
	volName     string
	uploader    *upload.Manager
	asyncUpload bool

	chunks *ChunkCache
	meta   *MetaCache

	sessMu sync.RWMutex
	sess   *transport.Session

	hMu          sync.RWMutex
	nextFH       atomic.Uint64
	byFH         map[uint64]*nativeHandle
	byRemote     map[uint64]uint64
	stageCommits stageCommitTracker

	spaceMu sync.RWMutex
	space   SpaceInfo
}

func NewLanDriveNativeFS(driveKey, driveLetter string, sess *transport.Session, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) *LanDriveNativeFS {
	return &LanDriveNativeFS{
		driveID:     driveKey,
		driveLetter: driveLetter,
		uploader:    uploader,
		asyncUpload: asyncUpload,
		chunks:      NewChunkCacheWithDisk(driveKey, cacheSizeMB, readAheadKB, disk),
		meta:        NewMetaCache(fileInfoTimeoutMs),
		sess:        sess,
		byFH:        make(map[uint64]*nativeHandle),
		byRemote:    make(map[uint64]uint64),
	}
}

func (fs *LanDriveNativeFS) SetVolumeName(name string) {
	fs.spaceMu.Lock()
	fs.volName = strings.TrimSpace(name)
	fs.spaceMu.Unlock()
}

func (fs *LanDriveNativeFS) GetCacheStats() CacheStats {
	return fs.chunks.Stats()
}

func (fs *LanDriveNativeFS) ClearCache() {
	fs.chunks.Clear()
	fs.meta.Clear()
}

func (fs *LanDriveNativeFS) HealthCheck() error {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return fmt.Errorf("LanDrive 会话已断开")
	}
	var resp protocol.HeartbeatResp
	return sess.CallJSON(protocol.OpHeartbeat, protocol.HeartbeatReq{
		ClientTimeUnixMs: time.Now().UnixMilli(),
	}, &resp)
}

func (fs *LanDriveNativeFS) CloseBackend() {
	fs.ClearCache()
	sess := fs.getSession()
	if sess != nil {
		sess.Close()
	}
}

func (fs *LanDriveNativeFS) GetSpaceInfo() SpaceInfo {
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

func (fs *LanDriveNativeFS) SwapSession(newSess *transport.Session) {
	fs.sessMu.Lock()
	fs.sess = newSess
	fs.sessMu.Unlock()

	fs.ClearCache()
	fs.hMu.Lock()
	for _, nh := range fs.byFH {
		nh.revoked.Store(true)
		nh.invalidateVer()
	}
	fs.byRemote = make(map[uint64]uint64)
	fs.hMu.Unlock()
}

func (fs *LanDriveNativeFS) getSession() *transport.Session {
	fs.sessMu.RLock()
	defer fs.sessMu.RUnlock()
	return fs.sess
}

func (fs *LanDriveNativeFS) MarkHandleRevoked(remoteID uint64, relPath, reason string) {
	fs.hMu.RLock()
	fh, ok := fs.byRemote[remoteID]
	var nh *nativeHandle
	if ok {
		nh = fs.byFH[fh]
	}
	fs.hMu.RUnlock()
	if nh != nil {
		nh.revoked.Store(true)
		nh.invalidateVer()
		log.Printf("[WARN] native handle #%d (%s) revoked by server: %s", remoteID, relPath, reason)
	}
	fs.chunks.InvalidateFile(relPath)
	fs.meta.Invalidate(relPath)
}

func ntToRel(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	cleaned := path.Clean("/" + s)
	if cleaned == "" || cleaned == "." {
		return "/"
	}
	return cleaned
}

func relToNT(rel string) string {
	cleaned := ntToRel(rel)
	if cleaned == "/" {
		return `\`
	}
	return strings.ReplaceAll(cleaned, "/", `\`)
}

func attrToWinFileInfo(a *protocol.AttrEntry, forceReadOnly bool) winfspnative.FileInfo {
	attrs := a.Attributes
	if a.IsDir {
		attrs |= winAttrDirectory
		attrs &^= winAttrNormal
	} else {
		attrs &^= winAttrDirectory
		if forceReadOnly {
			attrs |= winAttrReadonly
		}
		if attrs == 0 {
			attrs = winAttrNormal
		}
	}
	var size, alloc uint64
	if !a.IsDir {
		if a.Size > 0 {
			size = uint64(a.Size)
		}
		if a.AllocationSize > 0 {
			alloc = uint64(a.AllocationSize)
		} else {
			alloc = ((size + 4095) / 4096) * 4096
		}
	}
	chgNs := a.ChangeTimeNs
	if chgNs <= 0 {
		chgNs = a.ModifyTimeNs
	}
	return winfspnative.FileInfo{
		FileAttributes: attrs,
		AllocationSize: alloc,
		FileSize:       size,
		CreationTime:   winfspnative.UnixNsToFileTime(a.CreationTimeNs),
		LastAccessTime: winfspnative.UnixNsToFileTime(a.AccessTimeNs),
		LastWriteTime:  winfspnative.UnixNsToFileTime(a.ModifyTimeNs),
		ChangeTime:     winfspnative.UnixNsToFileTime(chgNs),
		IndexNumber:    a.IndexNumber,
	}
}

func synthWinFileInfo(isDir bool, size int64, modTime time.Time, forceRO bool) winfspnative.FileInfo {
	attrs := winAttrNormal
	if isDir {
		attrs = winAttrDirectory
	} else if forceRO {
		attrs |= winAttrReadonly
	}
	var sz, alloc uint64
	if !isDir && size > 0 {
		sz = uint64(size)
		alloc = ((sz + 4095) / 4096) * 4096
	}
	ft := winfspnative.UnixNsToFileTime(modTime.UnixNano())
	return winfspnative.FileInfo{
		FileAttributes: attrs,
		AllocationSize: alloc,
		FileSize:       sz,
		CreationTime:   ft,
		LastAccessTime: ft,
		LastWriteTime:  ft,
		ChangeTime:     ft,
	}
}

func mapProtoToNTSTATUS(code protocol.ErrCode) winfspnative.NTSTATUS {
	switch code {
	case protocol.ErrOK:
		return winfspnative.StatusSuccess
	case protocol.ErrAuthFailed, protocol.ErrPermissionDenied:
		return winfspnative.StatusAccessDenied
	case protocol.ErrReadOnlyShare:
		return winfspnative.StatusMediaWriteProtected
	case protocol.ErrNotFound:
		return winfspnative.StatusObjectNameNotFound
	case protocol.ErrAlreadyExists:
		return winfspnative.StatusObjectNameCollision
	case protocol.ErrSharingViolation:
		return winfspnative.StatusSharingViolation
	case protocol.ErrNotDir:
		return winfspnative.StatusNotADirectory
	case protocol.ErrIsDir:
		return winfspnative.StatusFileIsADirectory
	case protocol.ErrDirNotEmpty:
		return winfspnative.StatusDirectoryNotEmpty
	case protocol.ErrDiskFull:
		return winfspnative.StatusDiskFull
	case protocol.ErrInvalidHandle, protocol.ErrHandleRevoked:
		return winfspnative.StatusInvalidHandle
	case protocol.ErrInvalidPath, protocol.ErrInvalidArg:
		return winfspnative.StatusInvalidParameter
	case protocol.ErrNotSupported:
		return winfspnative.StatusNotImplemented
	default:
		return winfspnative.StatusInternalError
	}
}

func (fs *LanDriveNativeFS) invalidatePathCache(p string) {
	norm := normalizeCachePath(p)
	fs.chunks.InvalidateFile(p)
	fs.meta.Invalidate(p)
	fs.hMu.RLock()
	for _, nh := range fs.byFH {
		if normalizeCachePath(nh.relPath) == norm {
			nh.invalidateVer()
		}
	}
	fs.hMu.RUnlock()
}

func (fs *LanDriveNativeFS) invalidatePrefixCache(p string) {
	norm := normalizeCachePath(p)
	prefix := norm + "/"
	fs.chunks.InvalidatePrefix(p)
	fs.meta.InvalidateTree(p)
	fs.hMu.RLock()
	for _, nh := range fs.byFH {
		hp := normalizeCachePath(nh.relPath)
		if hp == norm || (len(hp) > len(prefix) && hp[:len(prefix)] == prefix) {
			nh.invalidateVer()
		}
	}
	fs.hMu.RUnlock()
}

func (fs *LanDriveNativeFS) closeLocalHandlesForPrefix(sess *transport.Session, targetPath string) int {
	norm := normalizeCachePath(targetPath)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	var remoteIDs []uint64
	fs.hMu.Lock()
	for _, nh := range fs.byFH {
		hp := normalizeCachePath(nh.relPath)
		if hp == norm || strings.HasPrefix(hp, prefix) {
			if nh.remoteID != 0 {
				remoteIDs = append(remoteIDs, nh.remoteID)
				delete(fs.byRemote, nh.remoteID)
				nh.remoteID = 0
				nh.revoked.Store(true)
			}
			nh.invalidateVer()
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

func (fs *LanDriveNativeFS) updateMovedHandlePaths(oldpath, newpath string) {
	oldNorm := normalizeCachePath(oldpath)
	oldPrefix := oldNorm
	if !strings.HasSuffix(oldPrefix, "/") {
		oldPrefix += "/"
	}
	fs.hMu.Lock()
	for _, nh := range fs.byFH {
		nh.stageMu.Lock()
		hp := normalizeCachePath(nh.relPath)
		if hp == oldNorm {
			nh.relPath = newpath
			nh.invalidateVer()
		} else if strings.HasPrefix(hp, oldPrefix) {
			normNew := strings.TrimRight(strings.ReplaceAll(newpath, `\`, "/"), "/")
			normOld := strings.TrimRight(strings.ReplaceAll(oldpath, `\`, "/"), "/")
			normCur := strings.ReplaceAll(nh.relPath, `\`, "/")
			if len(normCur) >= len(normOld) {
				nh.relPath = normNew + normCur[len(normOld):]
			}
			nh.invalidateVer()
		}
		nh.stageMu.Unlock()
	}
	fs.hMu.Unlock()
}

func (fs *LanDriveNativeFS) lookupActiveStage(p string) (size int64, modTime time.Time, ok bool) {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*nativeHandle, 0, len(fs.byFH))
	for _, nh := range fs.byFH {
		handles = append(handles, nh)
	}
	fs.hMu.RUnlock()
	for _, nh := range handles {
		nh.stageMu.Lock()
		if nh.stageFile != nil && !nh.stageReadOnly && !nh.stageCommitted && normalizeCachePath(nh.relPath) == target {
			fi, err := nh.stageFile.Stat()
			mt := nh.stageMtime
			nh.stageMu.Unlock()
			if err == nil {
				if mt.IsZero() {
					mt = fi.ModTime()
				}
				return fi.Size(), mt, true
			}
			continue
		}
		nh.stageMu.Unlock()
	}
	return 0, time.Time{}, false
}

func (fs *LanDriveNativeFS) setActiveStageModTime(p string, mtime time.Time) bool {
	if mtime.IsZero() {
		return false
	}
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*nativeHandle, 0, len(fs.byFH))
	for _, nh := range fs.byFH {
		handles = append(handles, nh)
	}
	fs.hMu.RUnlock()
	updated := false
	for _, nh := range handles {
		nh.stageMu.Lock()
		if nh.stageFile != nil && !nh.stageReadOnly && !nh.stageCommitted && normalizeCachePath(nh.relPath) == target {
			nh.stageMtime = mtime
			updated = true
		}
		nh.stageMu.Unlock()
	}
	return updated
}

func (fs *LanDriveNativeFS) flushActiveStageForPath(p string) {
	norm := normalizeCachePath(p)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	var targets []*nativeHandle
	for _, nh := range fs.byFH {
		nh.stageMu.Lock()
		hp := normalizeCachePath(nh.relPath)
		hasStage := nh.stageFile != nil && !nh.stageReadOnly && !nh.stageCommitted && !nh.unlinked
		nh.stageMu.Unlock()
		if hasStage && (hp == norm || strings.HasPrefix(hp, prefix)) {
			targets = append(targets, nh)
		}
	}
	fs.hMu.RUnlock()
	for _, nh := range targets {
		_ = fs.commitStageHandle(nh)
	}
	fs.stageCommits.WaitPrefix(p)
}

func (fs *LanDriveNativeFS) markStageUnlinkedForPath(p string) {
	norm := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*nativeHandle, 0, len(fs.byFH))
	for _, nh := range fs.byFH {
		handles = append(handles, nh)
	}
	fs.hMu.RUnlock()
	for _, nh := range handles {
		nh.stageMu.Lock()
		if normalizeCachePath(nh.relPath) == norm {
			nh.unlinked = true
			if nh.stageFile != nil && !nh.stageReadOnly && !nh.stageCommitted {
				sf := nh.stageFile
				sp := nh.stagePath
				nh.stageFile = nil
				nh.stageCommitted = true
				nh.stageMu.Unlock()
				_ = sf.Close()
				if sp != "" {
					_ = os.Remove(sp)
				}
				continue
			}
		}
		nh.stageMu.Unlock()
	}
}

func (fs *LanDriveNativeFS) resolveNormalizedNTPath(rel string) string {
	cleaned := ntToRel(rel)
	if cleaned == "/" {
		return `\`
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
			return nil, false
		}
		entries, ok := fs.fetchDirAll(sess, parentPath)
		if !ok {
			return nil, false
		}
		names := make([]string, 0, len(entries)+len(pendingList))
		for i := range entries {
			if entries[i].Name != "" {
				names = append(names, entries[i].Name)
			}
		}
		for _, pf := range pendingList {
			if pf.Name != "" {
				names = append(names, pf.Name)
			}
		}
		return names, true
	}
	return relToNT(resolveRealCasePath(cleaned, listDir))
}

func (fs *LanDriveNativeFS) fetchDirAll(sess *transport.Session, relDir string) ([]CachedAttr, bool) {
	var all []CachedAttr
	offset := 0
	for {
		var resp protocol.ReadDirResp
		err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
			RelPath: relDir,
			Offset:  offset,
			Limit:   500,
		}, &resp)
		if err != nil || resp.Code != protocol.ErrOK {
			return nil, false
		}
		for i := range resp.Entries {
			e := &resp.Entries[i]
			if e.Name == "" || e.Name == "." || e.Name == ".." {
				continue
			}
			all = append(all, protoAttrToCached(e))
		}
		if !resp.HasMore || len(resp.Entries) == 0 {
			break
		}
		offset = resp.NextOffset
	}
	fs.meta.PutDir(relDir, all)
	return all, true
}

func (fs *LanDriveNativeFS) getAttrCachedOrRemote(sess *transport.Session, rel string, handleID uint64, bypassCache bool) (protocol.AttrEntry, protocol.ErrCode, error) {
	if !bypassCache {
		if ca, exists, hit := fs.meta.GetAttr(rel); hit {
			if !exists {
				return protocol.AttrEntry{}, protocol.ErrNotFound, nil
			}
			return cachedToProtoAttr(&ca), protocol.ErrOK, nil
		}
	}
	var resp protocol.GetAttrResp
	if err := sess.CallJSON(protocol.OpGetAttr, protocol.GetAttrReq{
		RelPath:  rel,
		HandleID: handleID,
	}, &resp); err != nil {
		return protocol.AttrEntry{}, protocol.ErrIO, err
	}
	if resp.Code != protocol.ErrOK {
		if resp.Code == protocol.ErrNotFound {
			fs.meta.PutNotFound(rel)
		}
		return protocol.AttrEntry{}, resp.Code, nil
	}
	if !bypassCache {
		fs.meta.PutAttr(rel, protoAttrToCached(&resp.Attr))
		if !resp.Attr.IsDir {
			fs.chunks.ValidateFile(rel, FileVersion{
				MtimeNs: resp.Attr.ModifyTimeNs,
				Size:    resp.Attr.Size,
				Valid:   true,
			})
		}
	}
	return resp.Attr, protocol.ErrOK, nil
}

func (fs *LanDriveNativeFS) registerHandle(nh *nativeHandle) {
	fh := fs.nextFH.Add(1)
	fs.hMu.Lock()
	fs.byFH[fh] = nh
	if nh.remoteID != 0 {
		fs.byRemote[nh.remoteID] = fh
	}
	fs.hMu.Unlock()
}

func (fs *LanDriveNativeFS) unregisterHandle(nh *nativeHandle) {
	fs.hMu.Lock()
	if nh.remoteID != 0 {
		if fh, ok := fs.byRemote[nh.remoteID]; ok && fs.byFH[fh] == nh {
			delete(fs.byFH, fh)
			delete(fs.byRemote, nh.remoteID)
		}
	} else {
		for fh, cur := range fs.byFH {
			if cur == nh {
				delete(fs.byFH, fh)
				break
			}
		}
	}
	fs.hMu.Unlock()
}

func (fs *LanDriveNativeFS) GetVolumeInfo(vi *winfspnative.VolumeInfo) winfspnative.NTSTATUS {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	var resp protocol.StatFSResp
	if err := sess.CallJSON(protocol.OpStatFS, protocol.StatFSReq{}, &resp); err != nil {
		return winfspnative.StatusInternalError
	}
	if resp.Code != protocol.ErrOK {
		return mapProtoToNTSTATUS(resp.Code)
	}
	used := uint64(0)
	if resp.TotalBytes > resp.FreeBytes {
		used = resp.TotalBytes - resp.FreeBytes
	}
	fs.spaceMu.Lock()
	fs.space = SpaceInfo{TotalBytes: resp.TotalBytes, FreeBytes: resp.AvailBytes, UsedBytes: used}
	label := fs.volName
	fs.spaceMu.Unlock()
	if label == "" {
		label = "LanDrive"
	}

	vi.TotalSize = resp.TotalBytes
	vi.FreeSize = resp.AvailBytes
	vi.SetVolumeLabel(label)
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) GetSecurityByName(fileName string, pFileAttrs *uint32, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	rel := ntToRel(fileName)
	readOnly := sess.AccessLevel == protocol.AccessLevelReadOnly

	var attrs uint32
	if _, _, active := fs.lookupActiveStage(rel); active {
		attrs = winAttrNormal
	} else if _, ok := fs.uploader.LookupPending(fs.driveID, rel); ok {
		attrs = winAttrNormal
	} else {
		a, code, err := fs.getAttrCachedOrRemote(sess, rel, 0, false)
		if err != nil {
			return winfspnative.StatusInternalError
		}
		if code != protocol.ErrOK {
			return mapProtoToNTSTATUS(code)
		}
		attrs = attrToWinFileInfo(&a, readOnly).FileAttributes
	}
	if pFileAttrs != nil {
		*pFileAttrs = attrs
	}
	sd, err := winfspnative.GetCachedSecurityDescriptor(readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (fs *LanDriveNativeFS) GetSecurity(ctx interface{}, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	sess := fs.getSession()
	readOnly := sess != nil && sess.AccessLevel == protocol.AccessLevelReadOnly
	sd, err := winfspnative.GetCachedSecurityDescriptor(readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (fs *LanDriveNativeFS) Create(fileName string, createOptions, grantedAccess, fileAttrs uint32, allocationSize uint64, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return nil, winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return nil, winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	isDir := (createOptions & winfspnative.FileDirectoryFile) != 0

	if isDir {
		var resp protocol.MkdirRmdirResp
		if err := sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: rel, IsRmdir: false}, &resp); err != nil {
			return nil, winfspnative.StatusInternalError
		}
		if resp.Code != protocol.ErrOK {
			return nil, mapProtoToNTSTATUS(resp.Code)
		}
		fs.meta.Invalidate(rel)
		var nh *nativeHandle
		if sess.HasCap(protocol.ServerCapNativeOpenFlags) {
			dirAccess := grantedAccess &^ ntStripNonACLMask
			if dirAccess == 0 {
				dirAccess = 0x00100001 // SYNCHRONIZE | FILE_LIST_DIRECTORY
			}
			var oResp protocol.OpenCreateResp
			if err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
				RelPath:             rel,
				DesiredAccess:       dirAccess,
				ShareMode:           protocol.ShareRead | protocol.ShareWrite | protocol.ShareDelete,
				CreationDisposition: protocol.OpenExisting,
				Attributes:          fileAttrs,
				OpenFlags:           protocol.OpenFlagBackupSemantics | protocol.OpenFlagDirectoryOnly,
			}, &oResp); err == nil && oResp.Code == protocol.ErrOK {
				openInfo.FileInfo = attrToWinFileInfo(&oResp.Attr, false)
				if oResp.CanonicalRelPath != "" {
					openInfo.SetNormalizedName(relToNT(oResp.CanonicalRelPath))
				} else {
					openInfo.SetNormalizedName(fs.resolveNormalizedNTPath(rel))
				}
				nh = &nativeHandle{
					remoteID:      oResp.HandleID,
					relPath:       rel,
					isDir:         true,
					desiredAccess: dirAccess,
					shareMode:     protocol.ShareRead | protocol.ShareWrite | protocol.ShareDelete,
					lastAttr:      oResp.Attr,
				}
				nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
				fs.registerHandle(nh)
				return nh, winfspnative.StatusSuccess
			}
		}
		attr, gCode, gErr := fs.getAttrCachedOrRemote(sess, rel, 0, true)
		if gErr != nil || gCode != protocol.ErrOK {
			openInfo.FileInfo = synthWinFileInfo(true, 0, time.Now(), false)
		} else {
			openInfo.FileInfo = attrToWinFileInfo(&attr, false)
		}
		openInfo.SetNormalizedName(fs.resolveNormalizedNTPath(rel))
		nh = &nativeHandle{relPath: rel, isDir: true, desiredAccess: grantedAccess, lastAttr: attr}
		nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
		fs.registerHandle(nh)
		return nh, winfspnative.StatusSuccess
	}

	desiredAccess := grantedAccess &^ ntStripNonACLMask
	if desiredAccess == 0 {
		desiredAccess = protocol.AccessGenericRead | protocol.AccessGenericWrite
	}
	shareMode := protocol.ShareRead | protocol.ShareDelete
	openFlags := uint32(0)
	if sess.HasCap(protocol.ServerCapNativeOpenFlags) {
		openFlags |= protocol.OpenFlagNonDirectoryOnly
		if (createOptions & winfspnative.FileDeleteOnClose) != 0 {
			openFlags |= protocol.OpenFlagDeleteOnClose
		}
	}
	var resp protocol.OpenCreateResp
	err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
		RelPath:             rel,
		DesiredAccess:       desiredAccess,
		ShareMode:           shareMode,
		CreationDisposition: protocol.CreateNew,
		Attributes:          fileAttrs & 0x00007FFF,
		OpenFlags:           openFlags,
		AllocationSize:      int64(allocationSize),
	}, &resp)
	if err != nil {
		return nil, winfspnative.StatusInternalError
	}
	if resp.Code != protocol.ErrOK {
		return nil, mapProtoToNTSTATUS(resp.Code)
	}

	normNT := ""
	if sess.HasCap(protocol.ServerCapCanonicalPath) && resp.CanonicalRelPath != "" {
		normNT = relToNT(resp.CanonicalRelPath)
	} else {
		normNT = fs.resolveNormalizedNTPath(rel)
	}
	openInfo.FileInfo = attrToWinFileInfo(&resp.Attr, false)
	openInfo.SetNormalizedName(normNT)
	fs.invalidatePathCache(rel)

	canStage := fs.asyncUpload && fs.uploader != nil &&
		(createOptions&winfspnative.FileDeleteOnClose) == 0 &&
		!IsSyncOnlyFileName(rel) &&
		!fs.uploader.IsPanelUploading(fs.driveLetter, rel)
	if canStage {
		if sf, sp, sErr := CreateStageFile("ld"); sErr == nil {
			var cr protocol.CloseResp
			_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: resp.HandleID}, &cr)
			nh := &nativeHandle{
				relPath:       rel,
				desiredAccess: desiredAccess,
				shareMode:     shareMode,
				stageFile:     sf,
				stagePath:     sp,
				lastAttr:      resp.Attr,
			}
			fs.registerHandle(nh)
			return nh, winfspnative.StatusSuccess
		}
	}

	nh := &nativeHandle{
		remoteID:      resp.HandleID,
		relPath:       rel,
		desiredAccess: desiredAccess,
		shareMode:     shareMode,
		lastAttr:      resp.Attr,
	}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	fs.registerHandle(nh)
	return nh, winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Open(fileName string, createOptions, grantedAccess uint32, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return nil, winfspnative.StatusInternalError
	}
	rel := ntToRel(fileName)
	readOnly := sess.AccessLevel == protocol.AccessLevelReadOnly
	wantsDir := (createOptions & winfspnative.FileDirectoryFile) != 0
	wantsNonDir := (createOptions & winfspnative.FileNonDirectoryFile) != 0

	if (grantedAccess&winWriteAccessMask) == 0 && !wantsDir {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, rel); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				openInfo.FileInfo = synthWinFileInfo(false, pend.Size, pend.ModTime, readOnly)
				openInfo.SetNormalizedName(fs.resolveNormalizedNTPath(rel))
				nh := &nativeHandle{
					relPath:       rel,
					desiredAccess: grantedAccess,
					stageFile:     sf,
					stagePath:     pend.StagePath,
					stageReadOnly: true,
				}
				fs.registerHandle(nh)
				return nh, winfspnative.StatusSuccess
			}
		}
	}

	// On legacy v2.1.7 servers without BackupSemantics support, detect directories via GetAttr and use a virtual dir handle.
	if !sess.HasCap(protocol.ServerCapNativeOpenFlags) {
		a, code, err := fs.getAttrCachedOrRemote(sess, rel, 0, false)
		if err != nil {
			return nil, winfspnative.StatusInternalError
		}
		if code != protocol.ErrOK {
			return nil, mapProtoToNTSTATUS(code)
		}
		if wantsDir && !a.IsDir {
			return nil, winfspnative.StatusNotADirectory
		}
		if wantsNonDir && a.IsDir {
			return nil, winfspnative.StatusFileIsADirectory
		}
		if a.IsDir {
			openInfo.FileInfo = attrToWinFileInfo(&a, readOnly)
			openInfo.SetNormalizedName(fs.resolveNormalizedNTPath(rel))
			nh := &nativeHandle{relPath: rel, isDir: true, desiredAccess: grantedAccess, lastAttr: a}
			nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
			fs.registerHandle(nh)
			return nh, winfspnative.StatusSuccess
		}
	}

	desiredAccess := grantedAccess &^ ntStripNonACLMask
	if desiredAccess == 0 {
		desiredAccess = 0x00020080 // READ_CONTROL | FILE_READ_ATTRIBUTES
	}
	shareMode := protocol.ShareRead | protocol.ShareWrite | protocol.ShareDelete
	if !wantsDir && (desiredAccess&0x40000006) != 0 {
		shareMode = protocol.ShareRead | protocol.ShareDelete
	}

	openFlags := uint32(0)
	if sess.HasCap(protocol.ServerCapNativeOpenFlags) {
		openFlags |= protocol.OpenFlagBackupSemantics
		if wantsDir {
			openFlags |= protocol.OpenFlagDirectoryOnly
		} else if wantsNonDir {
			openFlags |= protocol.OpenFlagNonDirectoryOnly
		}
		if (createOptions & winfspnative.FileDeleteOnClose) != 0 {
			openFlags |= protocol.OpenFlagDeleteOnClose
		}
	}

	var resp protocol.OpenCreateResp
	err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
		RelPath:             rel,
		DesiredAccess:       desiredAccess,
		ShareMode:           shareMode,
		CreationDisposition: protocol.OpenExisting,
		OpenFlags:           openFlags,
	}, &resp)
	if err != nil {
		return nil, winfspnative.StatusInternalError
	}
	if resp.Code != protocol.ErrOK {
		return nil, mapProtoToNTSTATUS(resp.Code)
	}

	normNT := ""
	if sess.HasCap(protocol.ServerCapCanonicalPath) && resp.CanonicalRelPath != "" {
		normNT = relToNT(resp.CanonicalRelPath)
	} else {
		normNT = fs.resolveNormalizedNTPath(rel)
	}
	openInfo.FileInfo = attrToWinFileInfo(&resp.Attr, readOnly)
	openInfo.SetNormalizedName(normNT)

	ver := FileVersion{
		MtimeNs: resp.Attr.ModifyTimeNs,
		Size:    resp.Attr.Size,
		Valid:   !resp.Attr.IsDir,
	}
	if !resp.Attr.IsDir {
		fs.chunks.ValidateFile(rel, ver)
	}
	fs.meta.PutAttr(rel, protoAttrToCached(&resp.Attr))

	nh := &nativeHandle{
		remoteID:      resp.HandleID,
		relPath:       rel,
		isDir:         resp.Attr.IsDir,
		desiredAccess: desiredAccess,
		shareMode:     shareMode,
		ver:           ver,
		lastAttr:      resp.Attr,
	}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	fs.registerHandle(nh)
	return nh, winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Overwrite(ctx interface{}, fileAttrs uint32, replaceAttrs bool, allocationSize uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}

	nh.stageMu.Lock()
	if nh.stageFile != nil && !nh.stageReadOnly {
		err := nh.stageFile.Truncate(0)
		nh.stageMu.Unlock()
		if err != nil {
			return winfspnative.StatusInternalError
		}
		nh.dirty.Store(true)
		*fi = synthWinFileInfo(false, 0, time.Now(), false)
		return winfspnative.StatusSuccess
	}
	nh.stageMu.Unlock()

	var tResp protocol.TruncateResp
	if err := sess.CallJSON(protocol.OpTruncate, protocol.TruncateReq{
		RelPath:  nh.relPath,
		HandleID: nh.remoteID,
		Size:     0,
	}, &tResp); err != nil {
		return winfspnative.StatusInternalError
	}
	if tResp.Code != protocol.ErrOK {
		return mapProtoToNTSTATUS(tResp.Code)
	}
	nh.dirty.Store(true)
	nh.invalidateVer()
	fs.invalidatePathCache(nh.relPath)

	if fileAttrs != 0 && fileAttrs != winAttrInvalid {
		var stResp protocol.SetTimesResp
		_ = sess.CallJSON(protocol.OpSetTimes, protocol.SetTimesReq{
			RelPath:       nh.relPath,
			HandleID:      nh.remoteID,
			Attributes:    fileAttrs & 0x00007FFF,
			SetAttributes: true,
			ReturnAttr:    true,
		}, &stResp)
		if stResp.Code == protocol.ErrOK && stResp.Attr != nil {
			nh.setLastAttr(*stResp.Attr)
			*fi = attrToWinFileInfo(stResp.Attr, false)
			return winfspnative.StatusSuccess
		}
	}
	return fs.GetFileInfo(ctx, fi)
}

func (fs *LanDriveNativeFS) uploadStageToServer(ctx context.Context, relPath, stagePath string, desiredMtime time.Time, onProgress func(written int64)) error {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return fmt.Errorf("LanDrive 连接已断开")
	}
	src, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer src.Close()
	srcInfo, err := src.Stat()
	if err != nil {
		return err
	}
	totalSize := srcInfo.Size()

	var resp protocol.OpenCreateResp
	if err := sess.CallJSON(protocol.OpOpenCreate, protocol.OpenCreateReq{
		RelPath:             relPath,
		DesiredAccess:       protocol.AccessGenericWrite,
		ShareMode:           protocol.ShareRead | protocol.ShareDelete,
		CreationDisposition: protocol.CreateAlways,
		Attributes:          protocol.FileAttrNormal,
		AllocationSize:      totalSize,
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

	if ctx == nil {
		ctx = context.Background()
	}

	// Single-chunk fast path (<= 1 MB): zero extra goroutine overhead.
	if totalSize <= int64(uploadPipelineChunkBytes) {
		buf := make([]byte, uploadPipelineChunkBytes)
		var offset int64
		for {
			select {
			case <-ctx.Done():
				closeRemote()
				var ur protocol.UnlinkResp
				_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: relPath}, &ur)
				return ctx.Err()
			default:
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
	} else {
		// Large-file 4-worker concurrent 1 MB pipeline over yamux (OVERLAPPED offset writes on server).
		type writeJob struct {
			offset int64
			length int
		}
		pipeCtx, cancelPipe := context.WithCancel(ctx)
		defer cancelPipe()

		jobs := make(chan writeJob, uploadPipelineWorkers*2)
		var progress atomic.Int64
		var errOnce sync.Once
		var firstErr error
		setErr := func(e error) {
			if e == nil {
				return
			}
			errOnce.Do(func() {
				firstErr = e
				cancelPipe()
			})
		}

		var wg sync.WaitGroup
		for w := 0; w < uploadPipelineWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, uploadPipelineChunkBytes)
				for job := range jobs {
					if pipeCtx.Err() != nil {
						return
					}
					nr, rErr := src.ReadAt(buf[:job.length], job.offset)
					if rErr != nil && rErr != io.EOF {
						setErr(rErr)
						return
					}
					written := 0
					for written < nr {
						if pipeCtx.Err() != nil {
							return
						}
						n, code, wErr := sess.WriteAt(remoteID, buf[written:nr], job.offset+int64(written))
						if wErr != nil {
							setErr(wErr)
							return
						}
						if code != protocol.ErrOK {
							setErr(fmt.Errorf("服务端写入失败 (code=%d)", code))
							return
						}
						written += n
						curTotal := progress.Add(int64(n))
						if onProgress != nil {
							onProgress(curTotal)
						}
					}
				}
			}()
		}

	feedLoop:
		for off := int64(0); off < totalSize; off += int64(uploadPipelineChunkBytes) {
			chunkLen := uploadPipelineChunkBytes
			rem := totalSize - off
			if rem < int64(chunkLen) {
				chunkLen = int(rem)
			}
			select {
			case <-pipeCtx.Done():
				break feedLoop
			case jobs <- writeJob{offset: off, length: chunkLen}:
			}
		}
		close(jobs)
		wg.Wait()

		if firstErr != nil {
			closeRemote()
			if ctx.Err() != nil {
				var ur protocol.UnlinkResp
				_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: relPath}, &ur)
			}
			return firstErr
		}
		if ctx.Err() != nil {
			closeRemote()
			var ur protocol.UnlinkResp
			_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: relPath}, &ur)
			return ctx.Err()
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

func (fs *LanDriveNativeFS) commitStageHandle(nh *nativeHandle) winfspnative.NTSTATUS {
	nh.stageMu.Lock()
	if nh.stageFile == nil || nh.stageReadOnly || nh.stageCommitted {
		nh.stageMu.Unlock()
		return winfspnative.StatusSuccess
	}
	sf := nh.stageFile
	sp := nh.stagePath
	rel := nh.relPath
	desiredMtime := nh.stageMtime
	unlinked := nh.unlinked
	nh.stageFile = nil
	nh.stageCommitted = true
	var finishCommit func()
	if !unlinked {
		finishCommit = fs.stageCommits.Begin(rel)
	}
	nh.stageMu.Unlock()
	if finishCommit != nil {
		defer finishCommit()
	}

	fi, statErr := sf.Stat()
	_ = sf.Close()
	if unlinked {
		_ = os.Remove(sp)
		return winfspnative.StatusSuccess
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
		return winfspnative.StatusSuccess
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
			return winfspnative.StatusSuccess
		}
	}
	err := fs.uploadStageToServer(context.Background(), rel, sp, desiredMtime, nil)
	_ = os.Remove(sp)
	fs.invalidatePathCache(rel)
	if err != nil {
		applog.Error("LANDRIVE", fs.driveID, "同步上传文件 %s 失败: %v", rel, err)
		return winfspnative.StatusInternalError
	}
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Cleanup(ctx interface{}, fileName string, flags uint32) {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()

	if nh.deleteOnClose.Load() || (flags&winfspnative.CleanupDelete) != 0 {
		fs.markStageUnlinkedForPath(nh.relPath)
		fs.uploader.CancelByPath(fs.driveID, nh.relPath)
		fs.stageCommits.Wait(nh.relPath)
		if sess != nil && !sess.IsClosed() {
			var rid uint64
			if sess.HasCap(protocol.ServerCapCleanupDelete) && !nh.revoked.Load() {
				fs.hMu.Lock()
				rid = nh.remoteID
				if rid != 0 {
					nh.remoteID = 0
					delete(fs.byRemote, rid)
				}
				fs.hMu.Unlock()
			}
			if rid != 0 {
				var cr protocol.CloseResp
				_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{
					HandleID:      rid,
					DeleteOnClose: true,
					CleanupFlags:  flags,
				}, &cr)
			} else if nh.isDir {
				var resp protocol.MkdirRmdirResp
				_ = sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: nh.relPath, IsRmdir: true}, &resp)
			} else {
				var resp protocol.UnlinkResp
				_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: nh.relPath}, &resp)
				if resp.Code == protocol.ErrSharingViolation || resp.Code == protocol.ErrPermissionDenied {
					if fs.closeLocalHandlesForPrefix(sess, nh.relPath) > 0 {
						_ = sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: nh.relPath}, &resp)
					}
				}
			}
		}
		if nh.isDir {
			fs.invalidatePrefixCache(nh.relPath)
		} else {
			fs.invalidatePathCache(nh.relPath)
		}
		return
	}

	_ = fs.commitStageHandle(nh)
	if nh.dirty.Swap(false) && nh.remoteID != 0 && !nh.revoked.Load() && sess != nil && !sess.IsClosed() {
		var fr protocol.FlushResp
		_ = sess.CallJSON(protocol.OpFlush, protocol.FlushReq{HandleID: nh.remoteID}, &fr)
		fs.invalidatePathCache(nh.relPath)
	}
}

func (fs *LanDriveNativeFS) Close(ctx interface{}) {
	nh := ctx.(*nativeHandle)
	_ = fs.commitStageHandle(nh)
	fs.unregisterHandle(nh)

	nh.stageMu.Lock()
	sf := nh.stageFile
	nh.stageFile = nil
	nh.stageMu.Unlock()
	if sf != nil {
		_ = sf.Close()
		return
	}
	if nh.remoteID == 0 || nh.revoked.Load() {
		return
	}
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return
	}
	var cr protocol.CloseResp
	_ = sess.CallJSON(protocol.OpClose, protocol.CloseReq{HandleID: nh.remoteID}, &cr)
}

func (fs *LanDriveNativeFS) Read(ctx interface{}, buf []byte, offset uint64) (uint32, winfspnative.NTSTATUS) {
	nh := ctx.(*nativeHandle)
	if nh.revoked.Load() {
		return 0, winfspnative.StatusInvalidHandle
	}
	if len(buf) == 0 {
		return 0, winfspnative.StatusSuccess
	}
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return 0, winfspnative.StatusInternalError
	}

	nh.stageMu.Lock()
	if nh.stageFile != nil {
		n, err := nh.stageFile.ReadAt(buf, int64(offset))
		nh.stageMu.Unlock()
		if n == 0 && err == io.EOF {
			return 0, winfspnative.StatusEndOfFile
		}
		if err != nil && err != io.EOF {
			return 0, winfspnative.StatusInternalError
		}
		return uint32(n), winfspnative.StatusSuccess
	}
	stageCommitted := nh.stageCommitted
	nh.stageMu.Unlock()

	if stageCommitted {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, nh.relPath); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				n, rErr := sf.ReadAt(buf, int64(offset))
				_ = sf.Close()
				if n == 0 && rErr == io.EOF {
					return 0, winfspnative.StatusEndOfFile
				}
				if rErr != nil && rErr != io.EOF {
					return 0, winfspnative.StatusInternalError
				}
				return uint32(n), winfspnative.StatusSuccess
			}
		}
	}

	if nh.remoteID == 0 {
		return 0, winfspnative.StatusInvalidHandle
	}

	ver := nh.getVer()
	rc := fs.chunks.Read(nh.relPath, ver, buf, int64(offset), &nh.cursor, func(dst []byte, off int64) (int, int) {
		n, code, err := sess.ReadAt(nh.remoteID, dst, off)
		if err != nil {
			return 0, -int(winfspnative.StatusInternalError)
		}
		if code != protocol.ErrOK {
			return 0, -int(mapProtoToNTSTATUS(code))
		}
		return n, 0
	})
	if rc > 0 && ver.Valid && nh.cursor.IsSequential() {
		nextOff := int64(offset) + int64(rc)
		if ver.Size <= 0 || nextOff < ver.Size {
			nextBlock := nextOff / ChunkBlockSize
			if nh.lastPrefetchBlock.Load() != nextBlock && nh.prefetching.CompareAndSwap(false, true) {
				nh.lastPrefetchBlock.Store(nextBlock)
				rid := nh.remoteID
				rel := nh.relPath
				go func() {
					defer nh.prefetching.Store(false)
					if nh.revoked.Load() || sess.IsClosed() {
						return
					}
					// Prefetch two 512KB bursts (= 1 MB total lookahead) into ChunkCache.
					half := readPrefetchBytes / 2
					for step := 0; step < 2; step++ {
						off := nextOff + int64(step*half)
						if ver.Size > 0 && off >= ver.Size {
							break
						}
						fs.chunks.PrefetchRange(rel, ver, off, half, func(dst []byte, o int64) (int, int) {
							n, code, err := sess.ReadAt(rid, dst, o)
							if err != nil {
								return 0, -int(winfspnative.StatusInternalError)
							}
							if code != protocol.ErrOK {
								return 0, -int(mapProtoToNTSTATUS(code))
							}
							return n, 0
						})
					}
				}()
			}
		}
	}
	if rc < 0 {
		return 0, winfspnative.NTSTATUS(-rc)
	}
	if rc == 0 {
		return 0, winfspnative.StatusEndOfFile
	}
	return uint32(rc), winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Write(ctx interface{}, buf []byte, offset uint64, writeToEOF, constrainedIO bool, fi *winfspnative.FileInfo) (uint32, winfspnative.NTSTATUS) {
	nh := ctx.(*nativeHandle)
	if nh.revoked.Load() {
		return 0, winfspnative.StatusInvalidHandle
	}
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return 0, winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return 0, winfspnative.StatusMediaWriteProtected
	}

	targetOff := int64(offset)
	data := buf
	if writeToEOF || constrainedIO {
		curAttr, code, err := fs.getAttrCachedOrRemote(sess, nh.relPath, nh.remoteID, true)
		if err == nil && code == protocol.ErrOK {
			if writeToEOF {
				targetOff = curAttr.Size
			}
			if constrainedIO {
				if targetOff >= curAttr.Size {
					*fi = attrToWinFileInfo(&curAttr, false)
					return 0, winfspnative.StatusSuccess
				}
				rem := curAttr.Size - targetOff
				if int64(len(data)) > rem {
					data = data[:rem]
				}
			}
		}
	}

	nh.stageMu.Lock()
	if nh.stageFile != nil && !nh.stageReadOnly {
		n, err := nh.stageFile.WriteAt(data, targetOff)
		var sz int64
		if st, sErr := nh.stageFile.Stat(); sErr == nil {
			sz = st.Size()
		}
		nh.stageMu.Unlock()
		if err != nil {
			return 0, winfspnative.StatusInternalError
		}
		nh.dirty.Store(true)
		*fi = synthWinFileInfo(false, sz, time.Now(), false)
		return uint32(n), winfspnative.StatusSuccess
	}
	nh.stageMu.Unlock()

	n, code, err := sess.WriteAt(nh.remoteID, data, targetOff)
	if err != nil {
		return 0, winfspnative.StatusInternalError
	}
	if code != protocol.ErrOK {
		return 0, mapProtoToNTSTATUS(code)
	}
	nh.dirty.Store(true)
	nh.invalidateVer()
	fs.invalidatePathCache(nh.relPath)

	a := nh.getLastAttr()
	endPos := targetOff + int64(n)
	if endPos > a.Size {
		a.Size = endPos
		a.AllocationSize = ((endPos + 4095) / 4096) * 4096
	}
	a.ModifyTimeNs = time.Now().UnixNano()
	nh.setLastAttr(a)
	*fi = attrToWinFileInfo(&a, false)
	return uint32(n), winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Flush(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if ctx == nil {
		return winfspnative.StatusSuccess
	}
	nh := ctx.(*nativeHandle)
	nh.stageMu.Lock()
	sf := nh.stageFile
	ro := nh.stageReadOnly
	committed := nh.stageCommitted
	nh.stageMu.Unlock()
	if sf != nil {
		if !ro {
			_ = sf.Sync()
		}
		if fi != nil {
			_ = fs.GetFileInfo(ctx, fi)
		}
		return winfspnative.StatusSuccess
	}
	if committed {
		if fi != nil {
			_ = fs.GetFileInfo(ctx, fi)
		}
		return winfspnative.StatusSuccess
	}
	if nh.dirty.Swap(false) && nh.remoteID != 0 && !nh.revoked.Load() {
		sess := fs.getSession()
		if sess == nil || sess.IsClosed() {
			return winfspnative.StatusInternalError
		}
		var fr protocol.FlushResp
		if err := sess.CallJSON(protocol.OpFlush, protocol.FlushReq{HandleID: nh.remoteID}, &fr); err != nil {
			return winfspnative.StatusInternalError
		}
		if fr.Code != protocol.ErrOK {
			return mapProtoToNTSTATUS(fr.Code)
		}
	}
	if fi != nil {
		return fs.GetFileInfo(ctx, fi)
	}
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) GetFileInfo(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	readOnly := sess.AccessLevel == protocol.AccessLevelReadOnly

	nh.stageMu.Lock()
	if nh.stageFile != nil {
		st, sErr := nh.stageFile.Stat()
		mt := nh.stageMtime
		nh.stageMu.Unlock()
		if sErr == nil {
			if mt.IsZero() {
				mt = st.ModTime()
			}
			*fi = synthWinFileInfo(false, st.Size(), mt, readOnly)
			return winfspnative.StatusSuccess
		}
	} else {
		nh.stageMu.Unlock()
	}

	if pend, ok := fs.uploader.LookupPending(fs.driveID, nh.relPath); ok {
		*fi = synthWinFileInfo(false, pend.Size, pend.ModTime, readOnly)
		return winfspnative.StatusSuccess
	}

	a, code, err := fs.getAttrCachedOrRemote(sess, nh.relPath, nh.remoteID, nh.dirty.Load())
	if err != nil {
		return winfspnative.StatusInternalError
	}
	if code != protocol.ErrOK {
		return mapProtoToNTSTATUS(code)
	}
	nh.setLastAttr(a)
	*fi = attrToWinFileInfo(&a, readOnly)
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) SetBasicInfo(ctx interface{}, fileAttrs uint32, ctime, atime, mtime, chgTime uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}

	const ntFreeze = ^uint64(0)
	req := protocol.SetTimesReq{
		RelPath:       nh.relPath,
		HandleID:      nh.remoteID,
		SetAttributes: fileAttrs != 0 && fileAttrs != winAttrInvalid,
		Attributes:    fileAttrs & 0x00007FFF,
		ReturnAttr:    true,
	}
	if ctime == ntFreeze {
		req.PreserveTimeMask |= protocol.PreserveCreationTime
	} else if ctime > 0 {
		req.CreationTimeNs = winfspnative.FileTimeToUnixNs(ctime)
	}
	if atime == ntFreeze {
		req.PreserveTimeMask |= protocol.PreserveAccessTime
	} else if atime > 0 {
		req.AccessTimeNs = winfspnative.FileTimeToUnixNs(atime)
	}
	if mtime == ntFreeze {
		req.PreserveTimeMask |= protocol.PreserveModifyTime
	} else if mtime > 0 {
		req.ModifyTimeNs = winfspnative.FileTimeToUnixNs(mtime)
		mt := time.Unix(0, req.ModifyTimeNs)
		fs.setActiveStageModTime(nh.relPath, mt)
		fs.uploader.UpdatePendingModTime(fs.driveID, nh.relPath, mt)
	}
	if chgTime == ntFreeze {
		req.PreserveTimeMask |= protocol.PreserveChangeTime
	} else if chgTime > 0 {
		req.ChangeTimeNs = winfspnative.FileTimeToUnixNs(chgTime)
	}

	var resp protocol.SetTimesResp
	if err := sess.CallJSON(protocol.OpSetTimes, req, &resp); err != nil {
		return winfspnative.StatusInternalError
	}
	if resp.Code != protocol.ErrOK {
		return mapProtoToNTSTATUS(resp.Code)
	}
	fs.meta.Invalidate(nh.relPath)
	if resp.Attr != nil {
		nh.setLastAttr(*resp.Attr)
		*fi = attrToWinFileInfo(resp.Attr, false)
		return winfspnative.StatusSuccess
	}
	// Graceful downgrade for legacy v2.1.7 server that doesn't return Attr in SetTimesResp.
	return fs.GetFileInfo(ctx, fi)
}

func (fs *LanDriveNativeFS) SetFileSize(ctx interface{}, newSize uint64, setAllocationSize bool, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if setAllocationSize {
		return fs.GetFileInfo(ctx, fi)
	}

	nh.stageMu.Lock()
	if nh.stageFile != nil && !nh.stageReadOnly {
		err := nh.stageFile.Truncate(int64(newSize))
		nh.stageMu.Unlock()
		if err != nil {
			return winfspnative.StatusInternalError
		}
		nh.dirty.Store(true)
		*fi = synthWinFileInfo(false, int64(newSize), time.Now(), false)
		return winfspnative.StatusSuccess
	}
	nh.stageMu.Unlock()

	var resp protocol.TruncateResp
	if err := sess.CallJSON(protocol.OpTruncate, protocol.TruncateReq{
		RelPath:  nh.relPath,
		HandleID: nh.remoteID,
		Size:     int64(newSize),
	}, &resp); err != nil {
		return winfspnative.StatusInternalError
	}
	if resp.Code != protocol.ErrOK {
		return mapProtoToNTSTATUS(resp.Code)
	}
	nh.dirty.Store(true)
	nh.invalidateVer()
	fs.invalidatePathCache(nh.relPath)
	return fs.GetFileInfo(ctx, fi)
}

func (fs *LanDriveNativeFS) CanDelete(ctx interface{}, fileName string) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	if rel == "/" {
		return winfspnative.StatusAccessDenied
	}
	if sess.HasCap(protocol.ServerCapCleanupDelete) {
		var resp protocol.SetDeleteResp
		if err := sess.CallJSON(protocol.OpSetDelete, protocol.SetDeleteReq{
			HandleID:  nh.remoteID,
			RelPath:   rel,
			CheckOnly: true,
		}, &resp); err != nil {
			return winfspnative.StatusInternalError
		}
		if resp.Code == protocol.ErrPermissionDenied {
			return winfspnative.StatusCannotDelete
		}
		return mapProtoToNTSTATUS(resp.Code)
	}
	a, code, err := fs.getAttrCachedOrRemote(sess, rel, nh.remoteID, false)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	if code != protocol.ErrOK {
		return mapProtoToNTSTATUS(code)
	}
	if !a.IsDir && (a.Attributes&winAttrReadonly) != 0 {
		return winfspnative.StatusCannotDelete
	}
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) SetDelete(ctx interface{}, fileName string, deleteFile bool) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	if rel == "/" {
		return winfspnative.StatusAccessDenied
	}
	if sess.HasCap(protocol.ServerCapCleanupDelete) && nh.remoteID != 0 && !nh.revoked.Load() {
		var resp protocol.SetDeleteResp
		if err := sess.CallJSON(protocol.OpSetDelete, protocol.SetDeleteReq{
			HandleID:   nh.remoteID,
			RelPath:    rel,
			DeleteFile: deleteFile,
			CheckOnly:  false,
		}, &resp); err != nil {
			return winfspnative.StatusInternalError
		}
		if resp.Code != protocol.ErrOK {
			if deleteFile {
				nh.deleteOnClose.Store(false)
			}
			if resp.Code == protocol.ErrPermissionDenied {
				return winfspnative.StatusCannotDelete
			}
			return mapProtoToNTSTATUS(resp.Code)
		}
	}
	nh.deleteOnClose.Store(deleteFile)
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) Rename(ctx interface{}, fileName, newFileName string, replaceIfExists bool) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	if sess.AccessLevel == protocol.AccessLevelReadOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	oldRel := ntToRel(fileName)
	newRel := ntToRel(newFileName)

	fs.flushActiveStageForPath(oldRel)
	renamedPend, wasRunning := fs.uploader.RenamePending(fs.driveID, oldRel, newRel, fs.driveLetter)
	if wasRunning {
		time.Sleep(80 * time.Millisecond)
	}

	var resp protocol.RenameResp
	err := sess.CallJSON(protocol.OpRename, protocol.RenameReq{
		OldPath:         oldRel,
		NewPath:         newRel,
		ReplaceExisting: replaceIfExists,
		HandleID:        nh.remoteID,
	}, &resp)
	if err != nil {
		if renamedPend {
			fs.uploader.RenamePending(fs.driveID, newRel, oldRel, fs.driveLetter)
		}
		return winfspnative.StatusInternalError
	}
	if resp.Code == protocol.ErrSharingViolation || resp.Code == protocol.ErrPermissionDenied {
		closed := fs.closeLocalHandlesForPrefix(sess, oldRel)
		if !strings.EqualFold(oldRel, newRel) {
			closed += fs.closeLocalHandlesForPrefix(sess, newRel)
		}
		if closed > 0 || wasRunning {
			if wasRunning {
				time.Sleep(120 * time.Millisecond)
			}
			if err2 := sess.CallJSON(protocol.OpRename, protocol.RenameReq{
				OldPath:         oldRel,
				NewPath:         newRel,
				ReplaceExisting: replaceIfExists,
			}, &resp); err2 != nil {
				if renamedPend {
					fs.uploader.RenamePending(fs.driveID, newRel, oldRel, fs.driveLetter)
				}
				return winfspnative.StatusInternalError
			}
		}
	}
	fs.invalidatePrefixCache(oldRel)
	fs.invalidatePrefixCache(newRel)
	if resp.Code != protocol.ErrOK {
		if renamedPend && resp.Code != protocol.ErrNotFound {
			fs.uploader.RenamePending(fs.driveID, newRel, oldRel, fs.driveLetter)
		}
		if renamedPend && resp.Code == protocol.ErrNotFound {
			fs.updateMovedHandlePaths(oldRel, newRel)
			return winfspnative.StatusSuccess
		}
		return mapProtoToNTSTATUS(resp.Code)
	}
	fs.updateMovedHandlePaths(oldRel, newRel)
	return winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) GetDirInfoByName(ctx interface{}, fileName string) (winfspnative.DirEntry, winfspnative.NTSTATUS) {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.DirEntry{}, winfspnative.StatusInternalError
	}
	readOnly := sess.AccessLevel == protocol.AccessLevelReadOnly
	childRel := path.Join(nh.relPath, strings.ReplaceAll(fileName, `\`, "/"))

	if pend, ok := fs.uploader.LookupPending(fs.driveID, childRel); ok {
		return winfspnative.DirEntry{
			Name: pend.Name,
			Info: synthWinFileInfo(false, pend.Size, pend.ModTime, readOnly),
		}, winfspnative.StatusSuccess
	}

	if ca, exists, hit := fs.meta.GetAttr(childRel); hit {
		if !exists {
			return winfspnative.DirEntry{}, winfspnative.StatusObjectNameNotFound
		}
		pa := cachedToProtoAttr(&ca)
		name := pa.Name
		if name == "" || strings.ContainsAny(name, `/\`) {
			name = path.Base(childRel)
		}
		return winfspnative.DirEntry{
			Name: name,
			Info: attrToWinFileInfo(&pa, readOnly),
		}, winfspnative.StatusSuccess
	}

	if sess.HasCap(protocol.ServerCapReadDirPattern) && !strings.ContainsAny(fileName, `\/:`) && !strings.Contains(fileName, "..") {
		var resp protocol.ReadDirResp
		if err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
			RelPath: nh.relPath,
			Pattern: fileName,
			Offset:  0,
			Limit:   16,
		}, &resp); err == nil && resp.Code == protocol.ErrOK {
			for i := range resp.Entries {
				e := &resp.Entries[i]
				if strings.EqualFold(e.Name, fileName) {
					fs.meta.PutAttr(childRel, protoAttrToCached(e))
					return winfspnative.DirEntry{
						Name: e.Name,
						Info: attrToWinFileInfo(e, readOnly),
					}, winfspnative.StatusSuccess
				}
			}
			fs.meta.PutNotFound(childRel)
			return winfspnative.DirEntry{}, winfspnative.StatusObjectNameNotFound
		}
	}

	a, code, err := fs.getAttrCachedOrRemote(sess, childRel, 0, false)
	if err != nil {
		return winfspnative.DirEntry{}, winfspnative.StatusInternalError
	}
	if code != protocol.ErrOK {
		return winfspnative.DirEntry{}, mapProtoToNTSTATUS(code)
	}
	return winfspnative.DirEntry{
		Name: a.Name,
		Info: attrToWinFileInfo(&a, readOnly),
	}, winfspnative.StatusSuccess
}

func (fs *LanDriveNativeFS) ReadDirectory(ctx interface{}, pattern, marker string, addFn func(name string, fi winfspnative.FileInfo) bool) winfspnative.NTSTATUS {
	nh := ctx.(*nativeHandle)
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return winfspnative.StatusInternalError
	}
	readOnly := sess.AccessLevel == protocol.AccessLevelReadOnly

	var entries []CachedAttr
	if cached, hit := fs.meta.GetDir(nh.relPath); hit {
		entries = cached
	} else if sess.HasCap(protocol.ServerCapReadDirFileID) && nh.remoteID != 0 && nh.isDir && !nh.revoked.Load() {
		first := true
		for {
			var resp protocol.ReadDirResp
			err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
				RelPath:       nh.relPath,
				HandleID:      nh.remoteID,
				Restart:       first,
				Limit:         1000,
				IncludeFileID: true,
			}, &resp)
			if err != nil {
				return winfspnative.StatusInternalError
			}
			if resp.Code != protocol.ErrOK {
				return mapProtoToNTSTATUS(resp.Code)
			}
			first = false
			for i := range resp.Entries {
				e := &resp.Entries[i]
				if e.Name == "" || e.Name == "." || e.Name == ".." {
					continue
				}
				entries = append(entries, protoAttrToCached(e))
			}
			if !resp.HasMore {
				break
			}
		}
		fs.meta.PutDir(nh.relPath, entries)
	} else {
		fetched, ok := fs.fetchDirAll(sess, nh.relPath)
		if !ok {
			return winfspnative.StatusInternalError
		}
		entries = fetched
	}

	pendingList := fs.uploader.ListPendingInDir(fs.driveID, nh.relPath)
	pendingByName := make(map[string]upload.PendingFile, len(pendingList))
	for _, p := range pendingList {
		pendingByName[strings.ToLower(p.Name)] = p
	}
	emitted := make(map[string]struct{}, len(pendingList))

	skip := marker != ""
	shouldEmit := func(name string) bool {
		if !skip {
			return true
		}
		if strings.EqualFold(name, marker) {
			skip = false
		}
		return false
	}

	if nh.relPath != "/" {
		dotInfo := synthWinFileInfo(true, 0, time.Now(), readOnly)
		if shouldEmit(".") && !addFn(".", dotInfo) {
			return winfspnative.StatusSuccess
		}
		if shouldEmit("..") && !addFn("..", dotInfo) {
			return winfspnative.StatusSuccess
		}
	}

	for i := range entries {
		pa := cachedToProtoAttr(&entries[i])
		low := strings.ToLower(pa.Name)
		var fi winfspnative.FileInfo
		if pf, isPend := pendingByName[low]; isPend {
			emitted[low] = struct{}{}
			fi = synthWinFileInfo(false, pf.Size, pf.ModTime, readOnly)
		} else {
			fi = attrToWinFileInfo(&pa, readOnly)
		}
		if !shouldEmit(pa.Name) {
			continue
		}
		if !addFn(pa.Name, fi) {
			return winfspnative.StatusSuccess
		}
	}

	for _, pf := range pendingList {
		if _, done := emitted[strings.ToLower(pf.Name)]; done {
			continue
		}
		if !shouldEmit(pf.Name) {
			continue
		}
		if !addFn(pf.Name, synthWinFileInfo(false, pf.Size, pf.ModTime, readOnly)) {
			return winfspnative.StatusSuccess
		}
	}
	return winfspnative.StatusSuccess
}
