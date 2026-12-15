//go:build windows

package vfs

import (
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
	"landrive/client/internal/config"
	"landrive/client/internal/transport"
	"landrive/shared/protocol"
)

type localHandle struct {
	remoteID uint64
	relPath  string
	flags    int
	revoked  atomic.Bool
}

// LanDriveFS implements cgofuse/WinFsp FileSystemInterface with zero dirty cache and native sharing lock passthrough.
type LanDriveFS struct {
	fuse.FileSystemBase

	sessMu  sync.RWMutex
	sess    *transport.Session

	hMu      sync.RWMutex
	nextFH   atomic.Uint64
	byFH     map[uint64]*localHandle
	byRemote map[uint64]uint64
}

func NewLanDriveFS(sess *transport.Session) *LanDriveFS {
	return &LanDriveFS{
		sess:     sess,
		byFH:     make(map[uint64]*localHandle),
		byRemote: make(map[uint64]uint64),
	}
}

func (fs *LanDriveFS) SwapSession(newSess *transport.Session) {
	fs.sessMu.Lock()
	fs.sess = newSess
	fs.sessMu.Unlock()

	// Previous remote handles are invalidated after TCP reconnect.
	fs.hMu.Lock()
	for _, lh := range fs.byFH {
		lh.revoked.Store(true)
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
		log.Printf("[WARN] handle #%d (%s) revoked by server: %s", remoteID, relPath, reason)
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
	n, code, err := sess.ReadAt(lh.remoteID, buff, ofst)
	if err != nil {
		return -fuse.EIO
	}
	if code != protocol.ErrOK {
		return mapProtoErr(code)
	}
	return n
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
	// Read-only handles don't need FlushFileBuffers.
	if (lh.flags & fuse.O_ACCMODE) == fuse.O_RDONLY {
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
	return mapProtoErr(resp.Code)
}

func (fs *LanDriveFS) Utimens(path string, tmsp []fuse.Timespec) int {
	sess := fs.getSession()
	if sess == nil || sess.IsClosed() {
		return -fuse.EIO
	}
	var atimeNs, mtimeNs int64
	if len(tmsp) >= 2 {
		atimeNs = tmsp[0].Sec*1e9 + tmsp[0].Nsec
		mtimeNs = tmsp[1].Sec*1e9 + tmsp[1].Nsec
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
	if !ok {
		return nil, -fuse.EBADF
	}
	if lh.revoked.Load() {
		return nil, -fuse.EBADF
	}
	return lh, 0
}

func translateOpenFlags(flags int) (desiredAccess, shareMode, creationDisposition uint32) {
	switch flags & fuse.O_ACCMODE {
	case fuse.O_WRONLY:
		desiredAccess = protocol.AccessGenericWrite
		// Block concurrent writes while permitting shared reads and atomic rename/delete.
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

	// Never propagate FILE_ATTRIBUTE_READONLY onto directories (Windows uses it cosmetically for desktop.ini).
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

// MountManager supervises mounting, unmounting, and exponential-backoff automatic reconnection (SPEC 9.2).
type MountManager struct {
	mu           sync.Mutex
	cfg          *config.ClientConfig
	host         *fuse.FileSystemHost
	fs           *LanDriveFS
	sess         *transport.Session
	mounted      bool
	reconnecting bool
	stopReconnCh chan struct{}

	OnTOFU         transport.TOFUConfirmFunc
	OnFPMismatch   transport.FingerprintMismatchFunc
	OnLockConflict transport.LockConflictHandler
	OnState        func(statusText string, mounted bool)
}

func NewMountManager(cfg *config.ClientConfig) *MountManager {
	return &MountManager{cfg: cfg}
}

func (m *MountManager) StatusSnapshot() (mounted bool, drive, server, share, access, fp string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mounted = m.mounted
	drive = m.cfg.DriveLetter
	server = m.cfg.ServerAddr
	share = m.cfg.ShareName
	if m.sess != nil {
		access = m.sess.AccessLevel
		fp = m.sess.FingerprintPretty
	}
	return
}

func (m *MountManager) CurrentRole() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sess == nil {
		return ""
	}
	return m.sess.Role
}

func (m *MountManager) CurrentUsername() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Username
}

func (m *MountManager) ListLocks(relPath string) (*protocol.ListLocksResp, error) {
	m.mu.Lock()
	sess := m.sess
	m.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return nil, fmt.Errorf("客户端未连接服务器")
	}
	return sess.ListLocks(relPath)
}

func (m *MountManager) ForceUnlock(handleID uint64) (*protocol.ForceUnlockResp, error) {
	m.mu.Lock()
	sess := m.sess
	m.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return nil, fmt.Errorf("客户端未连接服务器")
	}
	return sess.ForceUnlock(handleID)
}

// ResolveRelPath maps a local Windows path (e.g. V:\docs\a.xlsx) to a share relative path (/docs/a.xlsx).
func (m *MountManager) ResolveRelPath(localPath string) (string, bool) {
	m.mu.Lock()
	mounted := m.mounted
	drive := config.NormalizeDriveLetter(m.cfg.DriveLetter)
	m.mu.Unlock()
	if !mounted {
		return "", false
	}
	clean := filepath.Clean(localPath)
	if len(clean) < 2 || !strings.EqualFold(clean[:2], drive) {
		return "", false
	}
	rest := strings.TrimPrefix(clean[2:], `\`)
	rest = strings.ReplaceAll(rest, `\`, "/")
	if rest == "" {
		return "/", true
	}
	return "/" + rest, true
}

func (m *MountManager) Mount(overridePassword string) error {
	m.mu.Lock()
	if m.mounted {
		m.mu.Unlock()
		return nil
	}
	m.stopReconnectLocked()
	serverAddr := m.cfg.ServerAddr
	shareName := m.cfg.ShareName
	username := m.cfg.Username
	drive := config.NormalizeDriveLetter(m.cfg.DriveLetter)
	pass := overridePassword
	if pass == "" {
		pass = m.cfg.GetPassword()
	}
	trustedFP := m.cfg.GetTrustedFingerprint(serverAddr)
	m.mu.Unlock()

	var ldFS *LanDriveFS
	sess, err := transport.Dial(transport.DialOptions{
		ServerAddr:    serverAddr,
		Username:      username,
		Password:      pass,
		ShareName:     shareName,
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
		},
		OnLockConflict: m.OnLockConflict,
		OnDisconnected: func(err error) {
			log.Printf("[WARN] session disconnected (%v), starting exponential backoff reconnect...", err)
			go m.startReconnectLoop(overridePassword)
		},
	})
	if err != nil {
		m.notifyState("连接失败: "+err.Error(), false)
		return err
	}

	ldFS = NewLanDriveFS(sess)
	host := fuse.NewFileSystemHost(ldFS)
	host.SetCapReaddirPlus(true)
	host.SetCapCaseInsensitive(true)

	// SPEC 5.1.1: FileInfoTimeout=0 disables dirty metadata/write caching on WinFsp.
	// -o uid=-1,gid=-1 ensures the mounting Windows user owns files with full NTFS RW DACL instead of S-1-5-0.
	mountOpts := []string{
		"-o", "uid=-1",
		"-o", "gid=-1",
		"-o", "FileInfoTimeout=0",
		"-o", "DirInfoTimeout=0",
		"-o", "VolumeInfoTimeout=1000",
		"-o", fmt.Sprintf("volname=LanDrive (%s)", shareName),
		"-o", "fsname=LanDrive",
	}

	mountErrCh := make(chan error, 1)
	go func() {
		ok := host.Mount(drive, mountOpts)
		if !ok {
			mountErrCh <- fmt.Errorf("WinFsp 挂载盘符 %s 失败（请确认已安装 WinFsp 且该盘符未被占用）", drive)
		}
	}()

	select {
	case mErr := <-mountErrCh:
		sess.Close()
		m.notifyState(mErr.Error(), false)
		return mErr
	case <-time.After(700 * time.Millisecond):
	}

	m.mu.Lock()
	m.sess = sess
	m.fs = ldFS
	m.host = host
	m.mounted = true
	m.mu.Unlock()

	m.notifyState(fmt.Sprintf("已挂载 %s (%s/%s)", drive, serverAddr, shareName), true)
	return nil
}

func (m *MountManager) Unmount() {
	m.mu.Lock()
	m.stopReconnectLocked()
	host := m.host
	sess := m.sess
	m.host = nil
	m.fs = nil
	m.sess = nil
	wasMounted := m.mounted
	m.mounted = false
	m.mu.Unlock()

	if host != nil && wasMounted {
		_ = host.Unmount()
	}
	if sess != nil {
		sess.Close()
	}
	m.notifyState("未挂载", false)
}

func (m *MountManager) stopReconnectLocked() {
	if m.reconnecting && m.stopReconnCh != nil {
		close(m.stopReconnCh)
		m.stopReconnCh = nil
		m.reconnecting = false
	}
}

func (m *MountManager) startReconnectLoop(overridePassword string) {
	m.mu.Lock()
	if !m.mounted || m.reconnecting {
		m.mu.Unlock()
		return
	}
	m.reconnecting = true
	stopCh := make(chan struct{})
	m.stopReconnCh = stopCh
	ldFS := m.fs
	m.mu.Unlock()

	m.notifyState("网络中断，正在自动重连...", true)
	backoff := time.Second
	const maxBackoff = 16 * time.Second

	for {
		select {
		case <-stopCh:
			return
		case <-time.After(backoff):
		}

		m.mu.Lock()
		if !m.mounted {
			m.reconnecting = false
			m.mu.Unlock()
			return
		}
		serverAddr := m.cfg.ServerAddr
		shareName := m.cfg.ShareName
		username := m.cfg.Username
		drive := m.cfg.DriveLetter
		pass := overridePassword
		if pass == "" {
			pass = m.cfg.GetPassword()
		}
		trustedFP := m.cfg.GetTrustedFingerprint(serverAddr)
		m.mu.Unlock()

		newSess, err := transport.Dial(transport.DialOptions{
			ServerAddr:    serverAddr,
			Username:      username,
			Password:      pass,
			ShareName:     shareName,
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
			},
			OnLockConflict: m.OnLockConflict,
			OnDisconnected: func(err error) {
				go m.startReconnectLoop(overridePassword)
			},
		})
		if err == nil {
			m.mu.Lock()
			m.sess = newSess
			m.reconnecting = false
			m.stopReconnCh = nil
			m.mu.Unlock()
			if ldFS != nil {
				ldFS.SwapSession(newSess)
			}
			log.Printf("[INFO] reconnected to %s/%s on %s", serverAddr, shareName, drive)
			m.notifyState(fmt.Sprintf("已挂载 %s (%s/%s)", drive, serverAddr, shareName), true)
			return
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (m *MountManager) notifyState(text string, mounted bool) {
	if m.OnState != nil {
		m.OnState(text, mounted)
	}
}
