//go:build windows

package vfs

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
)

type sftpHandle struct {
	mu             sync.Mutex
	file           *sftp.File
	stageFile      *os.File
	stagePath      string
	stageReadOnly  bool
	stageCommitted bool
	stageMtime     time.Time
	fullPath       string
	dirty          bool
	unlinked       bool

	verMu  sync.RWMutex
	ver    FileVersion
	cursor ReadCursor
}

func (h *sftpHandle) getVer() FileVersion {
	h.verMu.RLock()
	v := h.ver
	h.verMu.RUnlock()
	return v
}

func (h *sftpHandle) invalidateVer() {
	h.verMu.Lock()
	h.ver.Valid = false
	h.verMu.Unlock()
}

// SFTPFS implements a WinFsp/FUSE virtual filesystem over SSH/SFTP.
type SFTPFS struct {
	fuse.FileSystemBase
	readySignal

	driveID     string
	driveLetter string
	uploader    *upload.Manager
	asyncUpload bool
	readOnly    bool
	chunks      *ChunkCache
	meta        *MetaCache
	basePath    string
	sshClient   *ssh.Client
	client      *sftp.Client

	hMu          sync.RWMutex
	nextFH       atomic.Uint64
	byFH         map[uint64]*sftpHandle
	stageCommits stageCommitTracker
}

func NewSFTPFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) (*SFTPFS, error) {
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	var auths []ssh.AuthMethod
	if keyPath := strings.TrimSpace(cfg.PrivateKeyPath); keyPath != "" {
		rawKey, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("读取私钥文件失败: %w", err)
		}
		var signer ssh.Signer
		if pass := cfg.GetPassphrase(); pass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(rawKey, []byte(pass))
		} else {
			signer, err = ssh.ParsePrivateKey(rawKey)
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if pwd := cfg.GetPassword(); pwd != "" {
		auths = append(auths, ssh.Password(pwd))
		auths = append(auths, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range ans {
				ans[i] = pwd
			}
			return ans, nil
		}))
	}
	if len(auths) == 0 {
		return nil, fmt.Errorf("请填写 SFTP 密码或私钥文件")
	}

	sshCfg := &ssh.ClientConfig{
		User:            strings.TrimSpace(cfg.Username),
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}

	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 SFTP 服务器 %s 失败: %w", addr, err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("连接 SFTP 服务器 %s 失败: %w", addr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	sshConn := ssh.NewClient(c, chans, reqs)
	sftpCli, err := sftp.NewClient(sshConn, sftp.MaxPacket(64*1024))
	if err != nil {
		_ = sshConn.Close()
		return nil, fmt.Errorf("初始化 SFTP 子系统失败: %w", err)
	}

	base := strings.TrimSpace(cfg.RemotePath)
	if base == "" {
		if wd, err := sftpCli.Getwd(); err == nil && wd != "" {
			base = wd
		} else {
			base = "/"
		}
	}
	base = path.Clean("/" + strings.TrimPrefix(base, "/"))

	if _, err := sftpCli.Stat(base); err != nil {
		_ = sftpCli.Close()
		_ = sshConn.Close()
		return nil, fmt.Errorf("SFTP 远程目录 %s 不可访问: %w", base, err)
	}

	return &SFTPFS{
		readySignal: newReadySignal(),
		driveID:     cfg.ID,
		driveLetter: config.NormalizeDriveLetter(cfg.DriveLetter),
		uploader:    uploader,
		asyncUpload: asyncUpload,
		readOnly:    cfg.ReadOnly,
		chunks:      NewChunkCacheWithDisk(cfg.ID, cacheSizeMB, readAheadKB, disk),
		meta:        NewMetaCache(fileInfoTimeoutMs),
		basePath:    base,
		sshClient:   sshConn,
		client:      sftpCli,
		byFH:        make(map[uint64]*sftpHandle),
	}, nil
}

func (fs *SFTPFS) Init() {
	fs.signalReady()
}

func (fs *SFTPFS) GetCacheStats() CacheStats {
	return fs.chunks.Stats()
}

func (fs *SFTPFS) ClearCache() {
	fs.chunks.Clear()
	fs.meta.Clear()
}

func (fs *SFTPFS) HealthCheck() error {
	if fs.client == nil {
		return fmt.Errorf("SFTP 客户端未连接")
	}
	_, err := fs.client.Stat(fs.basePath)
	return err
}

func (fs *SFTPFS) invalidatePathCache(p string) {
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

func (fs *SFTPFS) CloseBackend() {
	fs.ClearCache()
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		h.mu.Lock()
		if h.file != nil {
			_ = h.file.Close()
			h.file = nil
		}
		h.mu.Unlock()
		delete(fs.byFH, id)
	}
	fs.hMu.Unlock()
	done := make(chan struct{})
	go func() {
		if fs.client != nil {
			_ = fs.client.Close()
		}
		if fs.sshClient != nil {
			_ = fs.sshClient.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		if fs.sshClient != nil {
			_ = fs.sshClient.Close()
		}
	}
}

func (fs *SFTPFS) closeHandlesForPath(p string, markUnlinked bool) {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	all := make([]*sftpHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()
	for _, h := range all {
		h.mu.Lock()
		if normalizeCachePath(h.fullPath) == target {
			if h.file != nil {
				_ = h.file.Close()
				h.file = nil
			}
			if markUnlinked {
				h.unlinked = true
				if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted {
					sf := h.stageFile
					sp := h.stagePath
					h.stageFile = nil
					h.stageCommitted = true
					h.mu.Unlock()
					_ = sf.Close()
					if sp != "" {
						_ = os.Remove(sp)
					}
					continue
				}
			}
		}
		h.mu.Unlock()
	}
}

func (fs *SFTPFS) updateMovedHandlePaths(oldp, newp string) {
	oldNorm := normalizeCachePath(oldp)
	oldPrefix := oldNorm
	if !strings.HasSuffix(oldPrefix, "/") {
		oldPrefix += "/"
	}
	fs.hMu.RLock()
	all := make([]*sftpHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()
	for _, h := range all {
		h.mu.Lock()
		hp := normalizeCachePath(h.fullPath)
		if hp == oldNorm {
			h.fullPath = newp
			h.invalidateVer()
		} else if strings.HasPrefix(hp, oldPrefix) {
			normNew := strings.TrimRight(strings.ReplaceAll(newp, `\`, "/"), "/")
			normOld := strings.TrimRight(strings.ReplaceAll(oldp, `\`, "/"), "/")
			normCur := strings.ReplaceAll(h.fullPath, `\`, "/")
			if len(normCur) >= len(normOld) {
				h.fullPath = normNew + normCur[len(normOld):]
			}
			h.invalidateVer()
		}
		h.mu.Unlock()
	}
}

func (fs *SFTPFS) flushActiveStageForPath(p string) {
	norm := normalizeCachePath(p)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	var targets []*sftpHandle
	for _, h := range fs.byFH {
		h.mu.Lock()
		hp := normalizeCachePath(h.fullPath)
		hasStage := h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted && !h.unlinked
		h.mu.Unlock()
		if hasStage && (hp == norm || strings.HasPrefix(hp, prefix)) {
			targets = append(targets, h)
		}
	}
	fs.hMu.RUnlock()
	for _, h := range targets {
		_ = fs.commitStageHandle(h)
	}
	fs.stageCommits.WaitPrefix(p)
}

func (fs *SFTPFS) remotePath(p string) string {
	clean := path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	if clean == "/" {
		return fs.basePath
	}
	return path.Join(fs.basePath, strings.TrimPrefix(clean, "/"))
}

func (fs *SFTPFS) GetSpaceInfo() SpaceInfo {
	vfs, err := fs.client.StatVFS(fs.basePath)
	if err != nil || vfs == nil || vfs.Blocks == 0 {
		return SpaceInfo{Unlimited: true}
	}
	unit := vfs.Frsize
	if unit == 0 {
		unit = vfs.Bsize
	}
	if unit == 0 {
		unit = 4096
	}
	total := vfs.Blocks * unit
	free := vfs.Bavail * unit
	if free == 0 {
		free = vfs.Bfree * unit
	}
	used := uint64(0)
	if total > free {
		used = total - free
	}
	return SpaceInfo{TotalBytes: total, FreeBytes: free, UsedBytes: used}
}

func (fs *SFTPFS) Statfs(p string, stat *fuse.Statfs_t) int {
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

func (fs *SFTPFS) lookupActiveStage(p string) (size int64, modTime time.Time, ok bool) {
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*sftpHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	for _, h := range handles {
		h.mu.Lock()
		if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted && normalizeCachePath(h.fullPath) == target {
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

func (fs *SFTPFS) setActiveStageModTime(p string, mtime time.Time) bool {
	if mtime.IsZero() {
		return false
	}
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*sftpHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	updated := false
	for _, h := range handles {
		h.mu.Lock()
		if h.stageFile != nil && !h.stageReadOnly && !h.stageCommitted && normalizeCachePath(h.fullPath) == target {
			h.stageMtime = mtime
			updated = true
		}
		h.mu.Unlock()
	}
	return updated
}

func (fs *SFTPFS) Getattr(p string, stat *fuse.Stat_t, fh uint64) int {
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
	if !bypassCache {
		if ca, exists, hit := fs.meta.GetAttr(p); hit {
			if !exists {
				return -fuse.ENOENT
			}
			fillPosixStat(stat, ca.IsDir, ca.Size, time.Unix(0, ca.ModifyTimeNs), fs.readOnly)
			return 0
		}
	}
	fi, err := fs.client.Stat(fs.remotePath(p))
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

func (fs *SFTPFS) Opendir(p string) (int, uint64) {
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

func (fs *SFTPFS) Readdir(p string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	fill(".", nil, 0)
	fill("..", nil, 0)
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
	entries, err := fs.client.ReadDir(fs.remotePath(p))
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

func (fs *SFTPFS) Releasedir(p string, fh uint64) int { return 0 }

func (fs *SFTPFS) Mkdir(p string, mode uint32) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	rc := mapOSFileErr(fs.client.Mkdir(fs.remotePath(p)))
	if rc == 0 {
		fs.meta.Invalidate(p)
	}
	return rc
}

func (fs *SFTPFS) Rmdir(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	rc := mapOSFileErr(fs.client.RemoveDirectory(fs.remotePath(p)))
	if rc == 0 {
		fs.chunks.InvalidatePrefix(p)
		fs.meta.InvalidateTree(p)
	}
	return rc
}

func (fs *SFTPFS) Create(p string, flags int, mode uint32) (int, uint64) {
	return fs.openCommon(p, flags|fuse.O_CREAT)
}

func (fs *SFTPFS) Open(p string, flags int) (int, uint64) {
	return fs.openCommon(p, flags)
}

func (fs *SFTPFS) openCommon(p string, flags int) (int, uint64) {
	osFlags := fuseFlagsToOS(flags)
	if fs.readOnly && (osFlags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC)) != 0 {
		return -fuse.EROFS, ^uint64(0)
	}
	if (osFlags & (os.O_WRONLY | os.O_RDWR | os.O_CREATE | os.O_TRUNC)) == 0 {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, p); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				fh := fs.nextFH.Add(1)
				fs.hMu.Lock()
				fs.byFH[fh] = &sftpHandle{
					stageFile:     sf,
					stagePath:     pend.StagePath,
					stageReadOnly: true,
					fullPath:      p,
				}
				fs.hMu.Unlock()
				return 0, fh
			}
		}
	}
	f, err := fs.client.OpenFile(fs.remotePath(p), osFlags)
	if err != nil {
		return mapOSFileErr(err), ^uint64(0)
	}
	canStageWrite := fs.asyncUpload && fs.uploader != nil && !fs.readOnly &&
		((osFlags&(os.O_CREATE|os.O_TRUNC)) == (os.O_CREATE|os.O_TRUNC) || (osFlags&(os.O_CREATE|os.O_EXCL)) == (os.O_CREATE|os.O_EXCL) || (osFlags&os.O_TRUNC) != 0) &&
		!IsSyncOnlyFileName(p) &&
		!fs.uploader.IsPanelUploading(fs.driveLetter, p)
	if canStageWrite {
		if sf, sp, sErr := CreateStageFile("sftp"); sErr == nil {
			_ = f.Close()
			fs.invalidatePathCache(p)
			fh := fs.nextFH.Add(1)
			fs.hMu.Lock()
			fs.byFH[fh] = &sftpHandle{
				stageFile: sf,
				stagePath: sp,
				fullPath:  p,
			}
			fs.hMu.Unlock()
			return 0, fh
		}
	}
	var ver FileVersion
	if (osFlags & (os.O_TRUNC | os.O_CREATE)) != 0 {
		fs.invalidatePathCache(p)
	} else if ca, exists, hit := fs.meta.GetAttr(p); hit && exists && !ca.IsDir {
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
	fs.byFH[fh] = &sftpHandle{
		file:     f,
		fullPath: p,
		ver:      ver,
	}
	fs.hMu.Unlock()
	return 0, fh
}

func (fs *SFTPFS) Read(p string, buff []byte, ofst int64, fh uint64) int {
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
			f, oErr := fs.client.Open(fs.remotePath(fullPath))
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
	return fs.chunks.Read(h.fullPath, h.getVer(), buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
		h.mu.Lock()
		if h.file == nil {
			h.mu.Unlock()
			return 0, -fuse.EBADF
		}
		n, err := h.file.ReadAt(dst, off)
		h.mu.Unlock()
		if err != nil && err != io.EOF {
			return 0, mapOSFileErr(err)
		}
		return n, 0
	})
}

func (fs *SFTPFS) Write(p string, buff []byte, ofst int64, fh uint64) int {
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
	if h.file == nil {
		h.mu.Unlock()
		return -fuse.EBADF
	}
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

func (fs *SFTPFS) Flush(p string, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	return fs.commitStageHandle(h)
}

func (fs *SFTPFS) Fsync(p string, datasync bool, fh uint64) int {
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

func (fs *SFTPFS) uploadStageToSFTP(ctx context.Context, relPath, stagePath string, desiredMtime time.Time, onProgress func(int64)) error {
	src, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := fs.client.OpenFile(fs.remotePath(relPath), os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err
	}
	if err := copyWithProgress(ctx, dst, src, onProgress); err != nil {
		_ = dst.Close()
		if ctx != nil && ctx.Err() != nil {
			_ = fs.client.Remove(fs.remotePath(relPath))
		}
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if pend, ok := fs.uploader.LookupPending(fs.driveID, relPath); ok && !pend.ModTime.IsZero() {
		desiredMtime = pend.ModTime
	}
	if !desiredMtime.IsZero() {
		_ = fs.client.Chtimes(fs.remotePath(relPath), desiredMtime, desiredMtime)
	}
	return nil
}

func (fs *SFTPFS) commitStageHandle(h *sftpHandle) int {
	h.mu.Lock()
	if h.stageFile == nil || h.stageReadOnly || h.stageCommitted {
		h.mu.Unlock()
		return 0
	}
	sf := h.stageFile
	sp := h.stagePath
	fullPath := h.fullPath
	desiredMtime := h.stageMtime
	unlinked := h.unlinked
	h.stageFile = nil
	h.stageCommitted = true
	var finishCommit func()
	if !unlinked {
		finishCommit = fs.stageCommits.Begin(fullPath)
	}
	h.mu.Unlock()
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
			_ = fs.client.Chtimes(fs.remotePath(fullPath), desiredMtime, desiredMtime)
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
			UploadFn: func(ctx context.Context, targetRel, stagePath string, onProgress func(int64)) error {
				return fs.uploadStageToSFTP(ctx, targetRel, stagePath, desiredMtime, onProgress)
			},
			OnDone: func(targetRel string, success bool) {
				fs.invalidatePathCache(targetRel)
			},
		})
		if err == nil {
			fs.invalidatePathCache(fullPath)
			return 0
		}
	}
	err := fs.uploadStageToSFTP(context.Background(), fullPath, sp, desiredMtime, nil)
	_ = os.Remove(sp)
	fs.invalidatePathCache(fullPath)
	if err != nil {
		return mapOSFileErr(err)
	}
	return 0
}

func (fs *SFTPFS) Release(p string, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	fs.commitStageHandle(h)

	fs.hMu.Lock()
	if cur, exists := fs.byFH[fh]; exists && cur == h {
		delete(fs.byFH, fh)
	}
	fs.hMu.Unlock()

	h.mu.Lock()
	sf := h.stageFile
	h.stageFile = nil
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
	h.mu.Unlock()

	if sf != nil {
		_ = sf.Close()
	}
	return 0
}

func (fs *SFTPFS) Truncate(p string, size int64, fh uint64) int {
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
			if h.file != nil {
				err := h.file.Truncate(size)
				h.dirty = true
				h.mu.Unlock()
				fs.invalidatePathCache(h.fullPath)
				return mapOSFileErr(err)
			}
			h.mu.Unlock()
		}
	}
	fs.invalidatePathCache(p)
	return mapOSFileErr(fs.client.Truncate(fs.remotePath(p), size))
}

func (fs *SFTPFS) Rename(oldp, newp string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	fs.flushActiveStageForPath(oldp)
	renamedPend, wasRunning := fs.uploader.RenamePending(fs.driveID, oldp, newp, fs.driveLetter)
	if wasRunning {
		time.Sleep(80 * time.Millisecond)
	}
	defer func() {
		fs.chunks.InvalidatePrefix(oldp)
		fs.chunks.InvalidatePrefix(newp)
		fs.meta.InvalidateTree(oldp)
		fs.meta.InvalidateTree(newp)
	}()
	o := fs.remotePath(oldp)
	n := fs.remotePath(newp)
	if err := fs.client.PosixRename(o, n); err != nil {
		fs.closeHandlesForPath(oldp, false)
		if !strings.EqualFold(o, n) {
			_ = fs.client.Remove(n)
		}
		err2 := fs.client.Rename(o, n)
		if err2 != nil {
			if renamedPend && mapOSFileErr(err2) == -fuse.ENOENT {
				fs.updateMovedHandlePaths(oldp, newp)
				return 0
			}
			if renamedPend {
				fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
			}
			return mapOSFileErr(err2)
		}
		fs.updateMovedHandlePaths(oldp, newp)
		return 0
	}
	fs.updateMovedHandlePaths(oldp, newp)
	return 0
}

func (fs *SFTPFS) Unlink(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	fs.uploader.CancelByPath(fs.driveID, p)
	fs.closeHandlesForPath(p, true)
	fs.stageCommits.Wait(p)
	err := fs.client.Remove(fs.remotePath(p))
	if err != nil {
		// Some SFTP servers (e.g. Windows OpenSSH) reject unlink while WinFsp still holds an open handle.
		fs.closeHandlesForPath(p, true)
		err = fs.client.Remove(fs.remotePath(p))
	}
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.invalidatePathCache(p)
	}
	return rc
}

func (fs *SFTPFS) Utimens(p string, tmsp []fuse.Timespec) int {
	if fs.readOnly {
		return -fuse.EROFS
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
	_ = fs.client.Chtimes(fs.remotePath(p), atime, mtime)
	fs.meta.Invalidate(p)
	return 0
}

func (fs *SFTPFS) Access(p string, mask uint32) int {
	if fs.readOnly && (mask&02) != 0 {
		return -fuse.EROFS
	}
	return 0
}
func (fs *SFTPFS) Chmod(p string, mode uint32) int            { return 0 }
func (fs *SFTPFS) Chown(p string, uid uint32, gid uint32) int { return 0 }
func (fs *SFTPFS) Chflags(p string, flags uint32) int         { return 0 }
func (fs *SFTPFS) Setcrtime(p string, tmsp fuse.Timespec) int { return 0 }
