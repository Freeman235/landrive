//go:build windows

package vfs

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
	"landrive/client/internal/transport"
	"landrive/shared/protocol"
)

type localHandle struct {
	remoteID uint64
	relPath  string
	flags    int
	dirty    atomic.Bool
	revoked  atomic.Bool
	ra       *ReadAheadBuf
}

// LanDriveFS implements cgofuse/WinFsp FileSystemInterface with short-TTL read-ahead, on-demand flush, and native sharing locks.
type LanDriveFS struct {
	fuse.FileSystemBase
	readySignal

	readAheadKB int

	sessMu  sync.RWMutex
	sess    *transport.Session

	hMu      sync.RWMutex
	nextFH   atomic.Uint64
	byFH     map[uint64]*localHandle
	byRemote map[uint64]uint64

	spaceMu sync.RWMutex
	space   SpaceInfo
}

func NewLanDriveFS(sess *transport.Session, readAheadKB int) *LanDriveFS {
	return &LanDriveFS{
		readySignal: newReadySignal(),
		readAheadKB: readAheadKB,
		sess:        sess,
		byFH:        make(map[uint64]*localHandle),
		byRemote:    make(map[uint64]uint64),
	}
}

func (fs *LanDriveFS) Init() {
	fs.signalReady()
}

func (fs *LanDriveFS) CloseBackend() {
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

	fs.hMu.Lock()
	for _, lh := range fs.byFH {
		lh.revoked.Store(true)
		lh.ra.Invalidate()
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
		lh.ra.Invalidate()
		log.Printf("[WARN] handle #%d (%s) revoked by server: %s", remoteID, relPath, reason)
	}
}

func (fs *LanDriveFS) invalidatePathReadAhead(path string) {
	fs.hMu.RLock()
	for _, lh := range fs.byFH {
		if lh.relPath == path {
			lh.ra.Invalidate()
		}
	}
	fs.hMu.RUnlock()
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

func (fs *LanDriveFS) Getattr(path string, stat *fuse.Stat_t, fh uint64) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var remoteID uint64
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		if lh, ok := fs.byFH[fh]; ok && !lh.revoked.Load() {
			remoteID = lh.remoteID
		}
		fs.hMu.RUnlock()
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
		return mapProtoErr(resp.Code)
	}
	fillStat(stat, &resp.Attr, sess.AccessLevel == protocol.AccessLevelReadOnly)
	return 0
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

	offset := 0
	for {
		var resp protocol.ReadDirResp
		err := sess.CallJSON(protocol.OpReadDir, protocol.ReadDirReq{
			RelPath: path,
			Offset:  offset,
			Limit:   500,
		}, &resp)
		if err != nil {
			return -fuse.EIO
		}
		if resp.Code != protocol.ErrOK {
			return mapProtoErr(resp.Code)
		}
		for i := range resp.Entries {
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
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Rmdir(path string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.MkdirRmdirResp
	if err := sess.CallJSON(protocol.OpMkdirRmdir, protocol.MkdirRmdirReq{RelPath: path, IsRmdir: true}, &resp); err != nil {
		return -fuse.EIO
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

	fh := fs.nextFH.Add(1)
	lh := &localHandle{
		remoteID: resp.HandleID,
		relPath:  path,
		flags:    flags,
		ra:       NewReadAheadBuf(fs.readAheadKB),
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
	return lh.ra.Read(buff, ofst, func(dst []byte, off int64) (int, int) {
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
	n, code, err := sess.WriteAt(lh.remoteID, buff, ofst)
	if err != nil {
		return -fuse.EIO
	}
	if code != protocol.ErrOK {
		return mapProtoErr(code)
	}
	lh.dirty.Store(true)
	fs.invalidatePathReadAhead(path)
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
	return fs.Flush(path, fh)
}

func (fs *LanDriveFS) Release(path string, fh uint64) int {
	fs.hMu.Lock()
	lh, ok := fs.byFH[fh]
	if ok {
		delete(fs.byFH, fh)
		delete(fs.byRemote, lh.remoteID)
	}
	fs.hMu.Unlock()
	if !ok || lh.revoked.Load() {
		return 0
	}
	lh.ra.Invalidate()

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
	fs.invalidatePathReadAhead(path)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Rename(oldpath string, newpath string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.RenameResp
	err := sess.CallJSON(protocol.OpRename, protocol.RenameReq{
		OldPath:         oldpath,
		NewPath:         newpath,
		ReplaceExisting: true,
	}, &resp)
	if err != nil {
		return -fuse.EIO
	}
	fs.invalidatePathReadAhead(oldpath)
	fs.invalidatePathReadAhead(newpath)
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Unlink(path string) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var resp protocol.UnlinkResp
	if err := sess.CallJSON(protocol.OpUnlink, protocol.UnlinkReq{RelPath: path}, &resp); err != nil {
		return -fuse.EIO
	}
	fs.invalidatePathReadAhead(path)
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
