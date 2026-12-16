//go:build windows

package vfs

import (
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
)

type sftpHandle struct {
	mu   sync.Mutex
	file *sftp.File
	ra   *ReadAheadBuf
}

// SFTPFS implements a WinFsp/FUSE virtual filesystem over SSH/SFTP.
type SFTPFS struct {
	fuse.FileSystemBase
	readySignal

	readOnly    bool
	readAheadKB int
	basePath    string
	sshClient   *ssh.Client
	client      *sftp.Client

	hMu    sync.RWMutex
	nextFH atomic.Uint64
	byFH   map[uint64]*sftpHandle
}

func NewSFTPFS(cfg *config.DriveConfig, readAheadKB int) (*SFTPFS, error) {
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
	sshConn, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		return nil, fmt.Errorf("连接 SFTP 服务器 %s 失败: %w", addr, err)
	}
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
		readOnly:    cfg.ReadOnly,
		readAheadKB: readAheadKB,
		basePath:    base,
		sshClient:   sshConn,
		client:      sftpCli,
		byFH:        make(map[uint64]*sftpHandle),
	}, nil
}

func (fs *SFTPFS) Init() {
	fs.signalReady()
}

func (fs *SFTPFS) CloseBackend() {
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		_ = h.file.Close()
		delete(fs.byFH, id)
	}
	fs.hMu.Unlock()
	if fs.client != nil {
		_ = fs.client.Close()
	}
	if fs.sshClient != nil {
		_ = fs.sshClient.Close()
	}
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

func (fs *SFTPFS) Getattr(p string, stat *fuse.Stat_t, fh uint64) int {
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			fi, err := h.file.Stat()
			h.mu.Unlock()
			if err == nil {
				fillPosixStat(stat, fi.IsDir(), fi.Size(), fi.ModTime(), fs.readOnly)
				return 0
			}
		}
	}
	fi, err := fs.client.Stat(fs.remotePath(p))
	if err != nil {
		return mapOSFileErr(err)
	}
	fillPosixStat(stat, fi.IsDir(), fi.Size(), fi.ModTime(), fs.readOnly)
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
	entries, err := fs.client.ReadDir(fs.remotePath(p))
	if err != nil {
		return mapOSFileErr(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." {
			continue
		}
		var st fuse.Stat_t
		fillPosixStat(&st, e.IsDir(), e.Size(), e.ModTime(), fs.readOnly)
		if !fill(name, &st, 0) {
			return 0
		}
	}
	return 0
}

func (fs *SFTPFS) Releasedir(p string, fh uint64) int { return 0 }

func (fs *SFTPFS) Mkdir(p string, mode uint32) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	return mapOSFileErr(fs.client.Mkdir(fs.remotePath(p)))
}

func (fs *SFTPFS) Rmdir(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	return mapOSFileErr(fs.client.RemoveDirectory(fs.remotePath(p)))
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
	f, err := fs.client.OpenFile(fs.remotePath(p), osFlags)
	if err != nil {
		return mapOSFileErr(err), ^uint64(0)
	}
	fh := fs.nextFH.Add(1)
	fs.hMu.Lock()
	fs.byFH[fh] = &sftpHandle{
		file: f,
		ra:   NewReadAheadBuf(fs.readAheadKB),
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
	return h.ra.Read(buff, ofst, func(dst []byte, off int64) (int, int) {
		h.mu.Lock()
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
	n, err := h.file.WriteAt(buff, ofst)
	h.mu.Unlock()
	h.ra.Invalidate()
	if err != nil {
		return mapOSFileErr(err)
	}
	return n
}

func (fs *SFTPFS) Flush(p string, fh uint64) int               { return 0 }
func (fs *SFTPFS) Fsync(p string, datasync bool, fh uint64) int { return 0 }

func (fs *SFTPFS) Release(p string, fh uint64) int {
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
			err := h.file.Truncate(size)
			h.mu.Unlock()
			h.ra.Invalidate()
			return mapOSFileErr(err)
		}
	}
	return mapOSFileErr(fs.client.Truncate(fs.remotePath(p), size))
}

func (fs *SFTPFS) Rename(oldp, newp string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	o := fs.remotePath(oldp)
	n := fs.remotePath(newp)
	if err := fs.client.PosixRename(o, n); err != nil {
		_ = fs.client.Remove(n)
		return mapOSFileErr(fs.client.Rename(o, n))
	}
	return 0
}

func (fs *SFTPFS) Unlink(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	return mapOSFileErr(fs.client.Remove(fs.remotePath(p)))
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
	_ = fs.client.Chtimes(fs.remotePath(p), atime, mtime)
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
