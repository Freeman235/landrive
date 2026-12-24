//go:build windows

package vfs

import (
	"context"
	"errors"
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

	"github.com/winfsp/cgofuse/fuse"
	"github.com/hirochachacha/go-smb2"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
)

type smbMountedShare struct {
	alias     string
	shareName string
	subPath   string // normalized relative dir inside share, e.g. "Work/2026", or "" for share root
	share     *smb2.Share
}

func (m *smbMountedShare) rootPath() string {
	if m == nil || m.subPath == "" {
		return "."
	}
	return m.subPath
}

func (m *smbMountedShare) joinPath(rel string) string {
	rel = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(rel, `\`, "/")), "/")
	if rel == "" || rel == "." {
		return m.rootPath()
	}
	if m.subPath == "" {
		return rel
	}
	return path.Join(m.subPath, rel)
}

// normalizeSMBShareMount splits optional "ShareName/sub/dir" input, cleans SubPath against traversal,
// and computes a safe default top-level folder alias.
func normalizeSMBShareMount(shareName, subPath, alias string) (cleanShare, cleanSub, cleanAlias string) {
	rawShare := strings.TrimSpace(strings.ReplaceAll(shareName, `\`, "/"))
	rawShare = strings.Trim(rawShare, "/")
	rawSub := strings.TrimSpace(strings.ReplaceAll(subPath, `\`, "/"))
	rawSub = strings.Trim(rawSub, "/")

	if idx := strings.Index(rawShare, "/"); idx >= 0 {
		extraSub := strings.Trim(rawShare[idx+1:], "/")
		rawShare = strings.TrimSpace(rawShare[:idx])
		if extraSub != "" {
			if rawSub != "" {
				rawSub = extraSub + "/" + rawSub
			} else {
				rawSub = extraSub
			}
		}
	}
	cleanShare = rawShare

	if rawSub != "" {
		cleaned := strings.TrimPrefix(path.Clean("/"+rawSub), "/")
		if cleaned != "" && cleaned != "." {
			cleanSub = cleaned
		}
	}

	cleanAlias = strings.TrimSpace(alias)
	cleanAlias = strings.NewReplacer("/", "_", `\`, "_", ":", "_").Replace(cleanAlias)
	cleanAlias = strings.TrimSpace(cleanAlias)
	if cleanAlias == "" || cleanAlias == "." || cleanAlias == ".." {
		if cleanSub != "" {
			cleanAlias = path.Base(cleanSub)
		} else {
			cleanAlias = cleanShare
		}
	}
	return cleanShare, cleanSub, cleanAlias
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

func (h *smbHandle) ensureOpenLocked(fs *SMBUnionFS) (*smb2.File, error) {
	if h.file != nil {
		return h.file, nil
	}
	if h.unlinked {
		return nil, os.ErrNotExist
	}
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(h.fullPath)
	if !ok || isVRoot || isEntryRoot {
		return nil, os.ErrNotExist
	}
	h.ms = ms
	h.relPath = sub
	reopenFlags := h.osFlags &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC)
	f, err := ms.share.OpenFile(sub, reopenFlags, 0666)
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

var _ fuse.FileSystemGetpath = (*SMBUnionFS)(nil)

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

	// Connection config retained in-memory for transparent auto-reconnect & keepalive.
	host      string
	port      int
	domain    string
	username  string
	password  string
	shareDefs []config.SMBShareMount

	connMu     sync.RWMutex
	reconnMu   sync.Mutex
	connGen    uint64
	conn       net.Conn
	session    *smb2.Session
	shares     []*smbMountedShare
	byAliasLow map[string]*smbMountedShare

	stopCh    chan struct{}
	closeOnce sync.Once

	hMu          sync.RWMutex
	nextFH       atomic.Uint64
	byFH         map[uint64]*smbHandle
	stageCommits stageCommitTracker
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

// ListSMBSubdirs lists direct child directories under shareName[/subPath] for the UI folder picker.
func ListSMBSubdirs(host string, port int, domain, username, password, shareName, subPath string) ([]string, error) {
	cleanShare, cleanSub, _ := normalizeSMBShareMount(shareName, subPath, "")
	if cleanShare == "" {
		return nil, fmt.Errorf("请指定 SMB 共享名")
	}
	if port <= 0 {
		port = 445
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("连接 SMB 服务器 %s 失败: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     username,
			Password: password,
			Domain:   domain,
		},
	}
	sess, err := d.Dial(conn)
	if err != nil {
		if isSMBConnErr(err) {
			return nil, fmt.Errorf("SMB 握手连接中断: %w", err)
		}
		return nil, fmt.Errorf("SMB 登录认证失败: %w", err)
	}
	defer sess.Logoff()

	sh, err := sess.Mount(cleanShare)
	if err != nil {
		return nil, fmt.Errorf("打开 SMB 共享「%s」失败: %w", cleanShare, err)
	}
	defer sh.Umount()

	target := "."
	if cleanSub != "" {
		target = cleanSub
	}
	entries, err := sh.ReadDir(target)
	if err != nil {
		return nil, fmt.Errorf("读取目录「%s」失败: %w", target, err)
	}
	dirs := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := strings.TrimSpace(e.Name())
		if name == "" || name == "." || name == ".." {
			continue
		}
		dirs = append(dirs, name)
	}
	sort.Slice(dirs, func(i, j int) bool {
		return strings.ToLower(dirs[i]) < strings.ToLower(dirs[j])
	})
	return dirs, nil
}

func uniqueSMBShares(mounts []*smbMountedShare) []*smb2.Share {
	seen := make(map[*smb2.Share]struct{}, len(mounts))
	out := make([]*smb2.Share, 0, len(mounts))
	for _, m := range mounts {
		if m == nil || m.share == nil {
			continue
		}
		if _, dup := seen[m.share]; dup {
			continue
		}
		seen[m.share] = struct{}{}
		out = append(out, m.share)
	}
	return out
}

func dialSMBShares(host string, port int, domain, username, password string, shareDefs []config.SMBShareMount) (net.Conn, *smb2.Session, []*smbMountedShare, map[string]*smbMountedShare, error) {
	if port <= 0 {
		port = 445
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("连接 SMB 服务器 %s 失败: %w", addr, err)
	}

	// Bound SMB2 negotiation, NTLM auth, and share tree-connect so a dead/flaky network cannot hang Connect indefinitely.
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     username,
			Password: password,
			Domain:   domain,
		},
	}
	sess, err := d.Dial(conn)
	if err != nil {
		_ = conn.Close()
		if isSMBConnErr(err) {
			return nil, nil, nil, nil, fmt.Errorf("SMB 握手连接中断: %w", err)
		}
		return nil, nil, nil, nil, fmt.Errorf("SMB 认证失败: %w", err)
	}

	mounted := make([]*smbMountedShare, 0, len(shareDefs))
	byAlias := make(map[string]*smbMountedShare, len(shareDefs))
	openedByShareLow := make(map[string]*smb2.Share)
	cleanupOpened := func() {
		for _, sh := range openedByShareLow {
			_ = sh.Umount()
		}
		_ = sess.Logoff()
		_ = conn.Close()
	}

	for _, sd := range shareDefs {
		sName, subPath, alias := normalizeSMBShareMount(sd.ShareName, sd.SubPath, sd.Alias)
		if sName == "" {
			continue
		}
		shareKey := strings.ToLower(sName)
		sh, alreadyOpen := openedByShareLow[shareKey]
		if !alreadyOpen {
			sh, err = sess.Mount(sName)
			if err != nil {
				cleanupOpened()
				return nil, nil, nil, nil, fmt.Errorf("挂载 SMB 共享「%s」失败: %w", sName, err)
			}
			openedByShareLow[shareKey] = sh
		}
		if subPath != "" {
			fi, sErr := sh.Stat(subPath)
			if sErr != nil {
				cleanupOpened()
				if isSMBConnErr(sErr) {
					return nil, nil, nil, nil, fmt.Errorf("SMB 握手连接中断: 校验子目录「%s/%s」失败: %w", sName, subPath, sErr)
				}
				return nil, nil, nil, nil, fmt.Errorf("SMB 共享「%s」下的子目录「%s」不存在或无法访问: %w", sName, subPath, sErr)
			}
			if !fi.IsDir() {
				cleanupOpened()
				return nil, nil, nil, nil, fmt.Errorf("SMB 共享「%s」下的路径「%s」不是文件夹", sName, subPath)
			}
		}

		// Disambiguate duplicate top-level aliases so two aggregated subdirectories with the same leaf name both appear.
		finalAlias := alias
		if _, dup := byAlias[strings.ToLower(finalAlias)]; dup {
			cand := fmt.Sprintf("%s (%s)", alias, sName)
			if _, dup2 := byAlias[strings.ToLower(cand)]; !dup2 {
				finalAlias = cand
			} else {
				for idx := 2; ; idx++ {
					c := fmt.Sprintf("%s (%d)", alias, idx)
					if _, dupN := byAlias[strings.ToLower(c)]; !dupN {
						finalAlias = c
						break
					}
				}
			}
		}

		ms := &smbMountedShare{alias: finalAlias, shareName: sName, subPath: subPath, share: sh}
		mounted = append(mounted, ms)
		byAlias[strings.ToLower(finalAlias)] = ms
	}
	if len(mounted) == 0 {
		cleanupOpened()
		return nil, nil, nil, nil, fmt.Errorf("未找到有效的 SMB 共享配置")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, sess, mounted, byAlias, nil
}

func isSMBConnErr(err error) bool {
	if err == nil {
		return false
	}
	// Normal filesystem status errors must NEVER tear down the SMB session.
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) ||
		errors.Is(err, os.ErrExist) || errors.Is(err, os.ErrInvalid) {
		return false
	}
	// Unwrap *os.PathError / *os.LinkError so path components (e.g. "branch-session", "transport")
	// are NEVER matched against connection-error keywords.
	inner := err
	for {
		var pe *os.PathError
		if errors.As(inner, &pe) && pe.Err != nil {
			inner = pe.Err
			continue
		}
		var le *os.LinkError
		if errors.As(inner, &le) && le.Err != nil {
			inner = le.Err
			continue
		}
		break
	}
	if errors.Is(inner, os.ErrNotExist) || errors.Is(inner, os.ErrPermission) ||
		errors.Is(inner, os.ErrExist) || errors.Is(inner, os.ErrInvalid) {
		return false
	}
	if errors.Is(inner, io.EOF) || errors.Is(inner, io.ErrUnexpectedEOF) || errors.Is(inner, net.ErrClosed) {
		return true
	}
	var ne net.Error
	if errors.As(inner, &ne) {
		return true
	}
	msg := strings.ToLower(inner.Error())
	for _, kw := range []string{
		"connection error", "transport error", "session expired", "session deleted",
		"session closed", "network name was deleted", "network name is no longer available",
		"read tcp", "write tcp", "dial tcp", "wsarecv", "wsasend", "connectex",
		"broken pipe", "reset by peer", "forcibly closed", "closed network connection",
		"i/o timeout", "timed out", "connection aborted", "software caused connection abort",
		"connection refused", "unreachable", "no route to host", "semaphore timeout",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}

func NewSMBUnionFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) (*SMBUnionFS, error) {
	port := cfg.Port
	if port <= 0 {
		port = 445
	}
	shareDefs := append([]config.SMBShareMount(nil), cfg.SMBShares...)
	if len(shareDefs) == 0 && strings.TrimSpace(cfg.ShareName) != "" {
		shareDefs = []config.SMBShareMount{{ShareName: strings.TrimSpace(cfg.ShareName)}}
	}
	if len(shareDefs) == 0 {
		return nil, fmt.Errorf("请至少选择或添加一个 NAS SMB 共享目录")
	}
	pwd := cfg.GetPassword()
	conn, sess, mounted, byAlias, err := dialSMBShares(cfg.Host, port, cfg.Domain, cfg.Username, pwd, shareDefs)
	if err != nil {
		return nil, err
	}

	fs := &SMBUnionFS{
		readySignal:     newReadySignal(),
		driveID:         cfg.ID,
		driveLetter:     config.NormalizeDriveLetter(cfg.DriveLetter),
		uploader:        uploader,
		asyncUpload:     asyncUpload,
		readOnly:        cfg.ReadOnly,
		singleShareRoot: cfg.SingleShareRoot && len(mounted) == 1,
		chunks:          NewChunkCacheWithDisk(cfg.ID, cacheSizeMB, readAheadKB, disk),
		meta:            NewMetaCache(fileInfoTimeoutMs),
		host:            strings.TrimSpace(cfg.Host),
		port:            port,
		domain:          cfg.Domain,
		username:        cfg.Username,
		password:        pwd,
		shareDefs:       shareDefs,
		connGen:         1,
		conn:            conn,
		session:         sess,
		shares:          mounted,
		byAliasLow:      byAlias,
		stopCh:          make(chan struct{}),
		byFH:            make(map[uint64]*smbHandle),
	}
	go fs.keepaliveLoop()
	return fs, nil
}

func (fs *SMBUnionFS) currentConnGen() uint64 {
	fs.connMu.RLock()
	g := fs.connGen
	fs.connMu.RUnlock()
	return g
}

func (fs *SMBUnionFS) keepaliveLoop() {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fs.stopCh:
			return
		case <-ticker.C:
			fs.connMu.RLock()
			gen := fs.connGen
			var probe *smbMountedShare
			if len(fs.shares) > 0 {
				probe = fs.shares[0]
			}
			fs.connMu.RUnlock()
			if probe == nil {
				continue
			}
			errCh := make(chan error, 1)
			go func(p *smbMountedShare) {
				_, err := p.share.Stat(p.rootPath())
				errCh <- err
			}(probe)
			var err error
			select {
			case err = <-errCh:
			case <-time.After(5 * time.Second):
				err = fmt.Errorf("keepalive timeout: connection reset")
			case <-fs.stopCh:
				return
			}
			if err != nil && isSMBConnErr(err) {
				_ = fs.reconnect(gen, err)
			}
		}
	}
}

// reconnect transparently rebuilds the SMB2 TCP/Session/Share mounts when NAS drops idle connections or WiFi blips.
func (fs *SMBUnionFS) reconnect(failedGen uint64, cause error) error {
	select {
	case <-fs.stopCh:
		return os.ErrClosed
	default:
	}

	fs.reconnMu.Lock()
	defer fs.reconnMu.Unlock()

	select {
	case <-fs.stopCh:
		return os.ErrClosed
	default:
	}
	if fs.currentConnGen() != failedGen {
		return nil // Already reconnected by another goroutine
	}

	applog.Warn("SMB", fs.driveID, "SMB 连接 (%s) 异常 (%v)，正在自动重连...", fs.host, cause)
	newConn, newSess, newShares, newByAlias, err := dialSMBShares(fs.host, fs.port, fs.domain, fs.username, fs.password, fs.shareDefs)
	if err != nil {
		applog.Warn("SMB", fs.driveID, "SMB 自动重连 (%s) 失败: %v", fs.host, err)
		return err
	}

	fs.connMu.Lock()
	oldShares := fs.shares
	oldSess := fs.session
	oldConn := fs.conn
	fs.conn = newConn
	fs.session = newSess
	fs.shares = newShares
	fs.byAliasLow = newByAlias
	fs.connGen++
	fs.connMu.Unlock()

	// Close stale per-handle SMB2 file objects so subsequent I/O reopens cleanly on the new session.
	fs.hMu.RLock()
	handles := make([]*smbHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()
	for _, h := range handles {
		h.mu.Lock()
		h.file = nil
		if ms, _, _, _, ok := fs.resolve(h.fullPath); ok && ms != nil {
			h.ms = ms
		}
		h.mu.Unlock()
	}

	go func() {
		for _, sh := range uniqueSMBShares(oldShares) {
			_ = sh.Umount()
		}
		if oldSess != nil {
			_ = oldSess.Logoff()
		}
		if oldConn != nil {
			_ = oldConn.Close()
		}
	}()

	applog.Info("SMB", fs.driveID, "SMB 连接 (%s) 已自动恢复", fs.host)
	return nil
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

func (fs *SMBUnionFS) HealthCheck() error {
	fs.connMu.RLock()
	gen := fs.connGen
	var probe *smbMountedShare
	if len(fs.shares) > 0 {
		probe = fs.shares[0]
	}
	fs.connMu.RUnlock()
	if probe == nil {
		return fmt.Errorf("SMB 共享未挂载")
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := probe.share.Stat(probe.rootPath())
		errCh <- err
	}()
	var err error
	select {
	case err = <-errCh:
	case <-time.After(5 * time.Second):
		return fmt.Errorf("SMB 连接健康检查超时")
	}
	if err != nil {
		// Only attempt seamless inline reconnect when the NAS port is actually reachable;
		// if the network is down, return immediately so Watchdog can tear down and wait.
		if isSMBConnErr(err) && probeTCPPort(fs.host, fs.port, 1500*time.Millisecond) {
			if rErr := fs.reconnect(gen, err); rErr == nil {
				return nil
			}
		}
		return err
	}
	return nil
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
	fs.closeOnce.Do(func() {
		close(fs.stopCh)
	})
	fs.ClearCache()
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		h.mu.Lock()
		h.closeFileLocked()
		h.mu.Unlock()
		delete(fs.byFH, id)
	}
	fs.hMu.Unlock()

	fs.connMu.Lock()
	shares := fs.shares
	sess := fs.session
	conn := fs.conn
	fs.shares = nil
	fs.session = nil
	fs.conn = nil
	fs.connMu.Unlock()

	if conn != nil {
		// Bound graceful SMB2 Umount/Logoff so teardown never hangs on a dead network.
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	}
	done := make(chan struct{})
	go func() {
		for _, sh := range uniqueSMBShares(shares) {
			_ = sh.Umount()
		}
		if sess != nil {
			_ = sess.Logoff()
		}
		if conn != nil {
			_ = conn.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		if conn != nil {
			_ = conn.Close()
		}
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

func (fs *SMBUnionFS) resolve(p string) (ms *smbMountedShare, smbRel string, isVirtualRoot bool, isEntryRoot bool, ok bool) {
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, `\`, "/")), "/")
	fs.connMu.RLock()
	defer fs.connMu.RUnlock()
	if len(fs.shares) == 0 {
		return nil, "", false, false, false
	}
	if fs.singleShareRoot {
		m := fs.shares[0]
		if cleaned == "" || cleaned == "." {
			return m, m.rootPath(), false, true, true
		}
		return m, m.joinPath(cleaned), false, false, true
	}
	if cleaned == "" || cleaned == "." {
		return nil, "", true, false, true
	}
	parts := strings.SplitN(cleaned, "/", 2)
	m, exists := fs.byAliasLow[strings.ToLower(parts[0])]
	if !exists {
		return nil, "", false, false, false
	}
	if len(parts) == 1 || parts[1] == "" {
		return m, m.rootPath(), false, true, true
	}
	return m, m.joinPath(parts[1]), false, false, true
}

func (fs *SMBUnionFS) snapshotShares() []*smbMountedShare {
	fs.connMu.RLock()
	out := append([]*smbMountedShare(nil), fs.shares...)
	fs.connMu.RUnlock()
	return out
}

func (fs *SMBUnionFS) GetSpaceInfo() SpaceInfo {
	var totalBytes, freeBytes uint64
	seenVol := make(map[string]struct{})
	gen := fs.currentConnGen()
	reconnected := false
	shares := uniqueSMBShares(fs.snapshotShares())
	for i := 0; i < len(shares); i++ {
		sh := shares[i]
		info, err := sh.Statfs(".")
		if err != nil && isSMBConnErr(err) && !reconnected {
			reconnected = true
			if fs.reconnect(gen, err) == nil {
				shares = uniqueSMBShares(fs.snapshotShares())
				totalBytes, freeBytes = 0, 0
				seenVol = make(map[string]struct{})
				i = -1
				continue
			}
		}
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

	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT
	}
	if isVRoot {
		fillPosixStat(stat, true, 0, time.Now(), false)
		return 0
	}
	if isEntryRoot {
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
	gen := fs.currentConnGen()
	fi, err := ms.share.Stat(sub)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				ms, sub = ms2, sub2
				fi, err = ms.share.Stat(sub)
			}
		}
	}
	if err != nil {
		rc := mapOSFileErr(err)
		if rc == -fuse.ENOENT {
			fs.meta.PutNotFound(p)
		} else if rc == -fuse.EIO {
			applog.Warn("SMB", fs.driveID, "查询属性 %s 失败: %v", p, err)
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

func (fs *SMBUnionFS) Getpath(p string, fh uint64) (int, string) {
	cleaned := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return 0, "/"
	}

	listDir := func(parentPath string) ([]string, bool) {
		ms, sub, isVRoot, _, ok := fs.resolve(parentPath)
		if !ok {
			return nil, false
		}
		if isVRoot {
			shares := fs.snapshotShares()
			names := make([]string, 0, len(shares))
			for _, m := range shares {
				if m != nil && m.alias != "" {
					names = append(names, m.alias)
				}
			}
			return names, true
		}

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

		gen := fs.currentConnGen()
		entries, err := ms.share.ReadDir(sub)
		if err != nil && isSMBConnErr(err) {
			if fs.reconnect(gen, err) == nil {
				if ms2, sub2, _, _, ok2 := fs.resolve(parentPath); ok2 && ms2 != nil {
					ms, sub = ms2, sub2
					entries, err = ms.share.ReadDir(sub)
				}
			}
		}
		if err != nil {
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

		cached := make([]CachedAttr, 0, len(entries))
		names := make([]string, 0, len(entries)+len(pendingList))
		for _, e := range entries {
			name := e.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			cached = append(cached, CachedAttr{
				Name:         name,
				IsDir:        e.IsDir(),
				Size:         e.Size(),
				ModifyTimeNs: e.ModTime().UnixNano(),
			})
			names = append(names, name)
		}
		fs.meta.PutDir(parentPath, cached)
		for _, pf := range pendingList {
			if pf.Name != "" {
				names = append(names, pf.Name)
			}
		}
		return names, true
	}

	return 0, resolveRealCasePath(cleaned, listDir)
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

	ms, sub, isVRoot, _, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT
	}
	if isVRoot {
		now := time.Now()
		for _, m := range fs.snapshotShares() {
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

	gen := fs.currentConnGen()
	entries, err := ms.share.ReadDir(sub)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				ms, sub = ms2, sub2
				entries, err = ms.share.ReadDir(sub)
			}
		}
	}
	if err != nil {
		rc := mapOSFileErr(err)
		if rc != -fuse.ENOENT && rc != -fuse.ENOTDIR {
			applog.Warn("SMB", fs.driveID, "列出目录 %s 失败: %v", p, err)
		}
		return rc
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
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok || isVRoot || isEntryRoot {
		return -fuse.EACCES
	}
	gen := fs.currentConnGen()
	err := ms.share.Mkdir(sub, 0755)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				err = ms2.share.Mkdir(sub2, 0755)
			}
		}
	}
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.meta.Invalidate(p)
	} else if rc != -fuse.EEXIST {
		applog.Warn("SMB", fs.driveID, "创建目录 %s 失败: %v", p, err)
	}
	return rc
}

func (fs *SMBUnionFS) Rmdir(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok || isVRoot || isEntryRoot {
		return -fuse.EACCES
	}
	fs.closeHandlesUnderPrefix(p, true)
	gen := fs.currentConnGen()
	err := ms.share.Remove(sub)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				err = ms2.share.Remove(sub2)
			}
		}
	}
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.chunks.InvalidatePrefix(p)
		fs.meta.InvalidateTree(p)
	} else if rc != -fuse.ENOENT && rc != -fuse.ENOTEMPTY {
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
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok {
		return -fuse.ENOENT, ^uint64(0)
	}
	if isVRoot || isEntryRoot {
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

	gen := fs.currentConnGen()
	f, err := ms.share.OpenFile(sub, osFlags, 0666)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				ms, sub = ms2, sub2
				f, err = ms.share.OpenFile(sub, osFlags, 0666)
			}
		}
	}
	if err != nil {
		rc := mapOSFileErr(err)
		if rc == -fuse.EIO {
			applog.Warn("SMB", fs.driveID, "打开文件 %s 失败: %v", p, err)
		}
		return rc, ^uint64(0)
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
			gen := fs.currentConnGen()
			curMS, curSub := ms, relPath
			f, oErr := curMS.share.Open(curSub)
			if oErr != nil && isSMBConnErr(oErr) && fs.reconnect(gen, oErr) == nil {
				if ms2, sub2, _, _, ok2 := fs.resolve(fullPath); ok2 && ms2 != nil {
					curMS, curSub = ms2, sub2
					f, oErr = curMS.share.Open(curSub)
				}
			}
			if oErr != nil {
				return 0, mapOSFileErr(oErr)
			}
			n, err := f.ReadAt(dst, off)
			_ = f.Close()
			if err != nil && err != io.EOF && isSMBConnErr(err) && fs.reconnect(gen, err) == nil {
				if ms2, sub2, _, _, ok2 := fs.resolve(fullPath); ok2 && ms2 != nil {
					if f2, oErr2 := ms2.share.Open(sub2); oErr2 == nil {
						n, err = f2.ReadAt(dst, off)
						_ = f2.Close()
					} else {
						err = oErr2
					}
				}
			}
			if err != nil && err != io.EOF {
				return 0, mapOSFileErr(err)
			}
			return n, 0
		})
	}
	return fs.chunks.Read(fullPath, h.getVer(), buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
		gen := fs.currentConnGen()
		h.mu.Lock()
		f, oErr := h.ensureOpenLocked(fs)
		if oErr != nil {
			h.mu.Unlock()
			if isSMBConnErr(oErr) && fs.reconnect(gen, oErr) == nil {
				h.mu.Lock()
				f, oErr = h.ensureOpenLocked(fs)
				if oErr != nil {
					h.mu.Unlock()
					return 0, mapOSFileErr(oErr)
				}
			} else {
				return 0, mapOSFileErr(oErr)
			}
		}
		n, err := f.ReadAt(dst, off)
		if err != nil && err != io.EOF && isSMBConnErr(err) {
			h.closeFileLocked()
			h.mu.Unlock()
			if fs.reconnect(gen, err) == nil {
				h.mu.Lock()
				if f2, oErr2 := h.ensureOpenLocked(fs); oErr2 == nil {
					n, err = f2.ReadAt(dst, off)
				} else {
					err = oErr2
				}
				h.mu.Unlock()
			}
		} else {
			h.mu.Unlock()
		}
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
	gen := fs.currentConnGen()
	f, oErr := h.ensureOpenLocked(fs)
	if oErr != nil {
		h.mu.Unlock()
		if isSMBConnErr(oErr) && fs.reconnect(gen, oErr) == nil {
			h.mu.Lock()
			f, oErr = h.ensureOpenLocked(fs)
			if oErr != nil {
				h.mu.Unlock()
				return mapOSFileErr(oErr)
			}
		} else {
			return mapOSFileErr(oErr)
		}
	}
	n, err := f.WriteAt(buff, ofst)
	if err != nil && isSMBConnErr(err) {
		h.closeFileLocked()
		h.mu.Unlock()
		if fs.reconnect(gen, err) == nil {
			h.mu.Lock()
			if f2, oErr2 := h.ensureOpenLocked(fs); oErr2 == nil {
				n, err = f2.WriteAt(buff, ofst)
			} else {
				err = oErr2
			}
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
		return mapOSFileErr(err)
	}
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
	doUpload := func(curMS *smbMountedShare, curSub string) error {
		src, err := os.Open(stagePath)
		if err != nil {
			return err
		}
		defer src.Close()

		dst, err := curMS.share.OpenFile(curSub, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
		if err != nil {
			return err
		}
		if err := copyWithProgress(ctx, dst, src, onProgress); err != nil {
			_ = dst.Close()
			if ctx != nil && ctx.Err() != nil {
				_ = curMS.share.Remove(curSub)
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
			_ = curMS.share.Chtimes(curSub, desiredMtime, desiredMtime)
		}
		return nil
	}

	gen := fs.currentConnGen()
	if curMS, curSub, _, _, ok := fs.resolve(fullPath); ok && curMS != nil {
		ms, sub = curMS, curSub
	}
	err := doUpload(ms, sub)
	if err != nil && isSMBConnErr(err) && (ctx == nil || ctx.Err() == nil) {
		if fs.reconnect(gen, err) == nil {
			if curMS, curSub, _, _, ok := fs.resolve(fullPath); ok && curMS != nil {
				err = doUpload(curMS, curSub)
			}
		}
	}
	return err
}

func (fs *SMBUnionFS) flushActiveStageForPath(p string) {
	norm := normalizeCachePath(p)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	var targets []*smbHandle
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
			UploadFn: func(ctx context.Context, targetRel, stagePath string, onProgress func(int64)) error {
				return fs.uploadStageToSMB(ctx, ms, sub, targetRel, stagePath, desiredMtime, onProgress)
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
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	// Commit any staged write BEFORE removing fh from byFH so concurrent Rename/Unlink always sees this handle.
	fs.commitStageHandle(h)

	fs.hMu.Lock()
	if cur, exists := fs.byFH[fh]; exists && cur == h {
		delete(fs.byFH, fh)
	}
	fs.hMu.Unlock()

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
			gen := fs.currentConnGen()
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
			f, oErr := h.ensureOpenLocked(fs)
			if oErr != nil && isSMBConnErr(oErr) {
				h.mu.Unlock()
				if fs.reconnect(gen, oErr) == nil {
					h.mu.Lock()
					f, oErr = h.ensureOpenLocked(fs)
				} else {
					return mapOSFileErr(oErr)
				}
			}
			if oErr != nil {
				h.mu.Unlock()
				return mapOSFileErr(oErr)
			}
			err := f.Truncate(size)
			if err != nil && isSMBConnErr(err) {
				h.closeFileLocked()
				h.mu.Unlock()
				if fs.reconnect(gen, err) == nil {
					h.mu.Lock()
					if f2, oErr2 := h.ensureOpenLocked(fs); oErr2 == nil {
						err = f2.Truncate(size)
					} else {
						err = oErr2
					}
					h.dirty = true
					fullPath := h.fullPath
					h.mu.Unlock()
					fs.invalidatePathCache(fullPath)
					return mapOSFileErr(err)
				}
				return mapOSFileErr(err)
			}
			h.dirty = true
			fullPath := h.fullPath
			h.mu.Unlock()
			fs.invalidatePathCache(fullPath)
			return mapOSFileErr(err)
		}
	}
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok || isVRoot || isEntryRoot {
		return -fuse.EACCES
	}
	gen := fs.currentConnGen()
	err := ms.share.Truncate(sub, size)
	if err != nil && isSMBConnErr(err) && fs.reconnect(gen, err) == nil {
		if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
			err = ms2.share.Truncate(sub2, size)
		}
	}
	fs.invalidatePathCache(p)
	return mapOSFileErr(err)
}

func (fs *SMBUnionFS) copyCrossShareEntry(oldMS *smbMountedShare, oldSub string, newMS *smbMountedShare, newSub string) error {
	info, err := oldMS.share.Stat(oldSub)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := newMS.share.Mkdir(newSub, 0755); err != nil && !os.IsExist(err) {
			return err
		}
		entries, err := oldMS.share.ReadDir(oldSub)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := e.Name()
			if name == "." || name == ".." {
				continue
			}
			if err := fs.copyCrossShareEntry(oldMS, path.Join(oldSub, name), newMS, path.Join(newSub, name)); err != nil {
				return err
			}
		}
		_ = newMS.share.Chtimes(newSub, info.ModTime(), info.ModTime())
		return nil
	}
	src, err := oldMS.share.Open(oldSub)
	if err != nil {
		return err
	}
	dst, err := newMS.share.OpenFile(newSub, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		_ = src.Close()
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = src.Close()
		_ = newMS.share.Remove(newSub)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = src.Close()
		return err
	}
	_ = src.Close()
	if !info.ModTime().IsZero() {
		_ = newMS.share.Chtimes(newSub, info.ModTime(), info.ModTime())
	}
	return nil
}

func (fs *SMBUnionFS) removeRecursiveSMB(ms *smbMountedShare, sub string) error {
	info, err := ms.share.Stat(sub)
	if err != nil {
		return err
	}
	if info.IsDir() {
		entries, err := ms.share.ReadDir(sub)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := e.Name()
			if name == "." || name == ".." {
				continue
			}
			if err := fs.removeRecursiveSMB(ms, path.Join(sub, name)); err != nil {
				return err
			}
		}
	}
	return ms.share.Remove(sub)
}

func (fs *SMBUnionFS) Rename(oldp, newp string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	oldMS, oldSub, oldVRoot, oldEntryRoot, ok1 := fs.resolve(oldp)
	newMS, newSub, newVRoot, newEntryRoot, ok2 := fs.resolve(newp)
	if !ok1 || !ok2 || oldVRoot || newVRoot || oldEntryRoot || newEntryRoot {
		return -fuse.EACCES
	}
	// Flush active staged handles and wait for in-flight synchronous stage commits on oldp before Rename.
	fs.flushActiveStageForPath(oldp)
	// Close any local open SMB2 handles on source/target before Rename to prevent go-smb2 sharing violation.
	renamedPend, wasRunning := fs.uploader.RenamePending(fs.driveID, oldp, newp, fs.driveLetter)
	if wasRunning {
		time.Sleep(80 * time.Millisecond)
	}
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
	if oldMS.share == newMS.share {
		gen := fs.currentConnGen()
		err := oldMS.share.Rename(oldSub, newSub)
		if err != nil && isSMBConnErr(err) {
			if fs.reconnect(gen, err) == nil {
				if ms1, s1, _, _, k1 := fs.resolve(oldp); k1 && ms1 != nil {
					if ms2, s2, _, _, k2 := fs.resolve(newp); k2 && ms2 != nil {
						oldMS, oldSub, newMS, newSub = ms1, s1, ms2, s2
						err = oldMS.share.Rename(oldSub, newSub)
					}
				}
			}
		}
		if err != nil {
			// Fallback overwrite for atomic Office saves when target exists (never delete source on case-only rename!)
			if !strings.EqualFold(oldSub, newSub) {
				_ = oldMS.share.Remove(newSub)
				if err2 := oldMS.share.Rename(oldSub, newSub); err2 != nil {
					if renamedPend && mapOSFileErr(err2) == -fuse.ENOENT {
						updateMovedHandles()
						return 0
					}
					if renamedPend {
						fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
					}
					applog.Warn("SMB", fs.driveID, "重命名 %s -> %s 失败: %v", oldp, newp, err2)
					return mapOSFileErr(err2)
				}
				updateMovedHandles()
				return 0
			}
			if renamedPend && mapOSFileErr(err) == -fuse.ENOENT {
				updateMovedHandles()
				return 0
			}
			if renamedPend {
				fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
			}
			applog.Warn("SMB", fs.driveID, "重命名 %s -> %s 失败: %v", oldp, newp, err)
			return mapOSFileErr(err)
		}
		updateMovedHandles()
		return 0
	}
	// Cross-share move inside aggregated SMB drive: copy file/directory preserving mtime, then remove source.
	if err := fs.copyCrossShareEntry(oldMS, oldSub, newMS, newSub); err != nil {
		if renamedPend {
			fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
		}
		applog.Warn("SMB", fs.driveID, "跨共享移动复制 %s -> %s 失败: %v", oldp, newp, err)
		return mapOSFileErr(err)
	}
	if err := fs.removeRecursiveSMB(oldMS, oldSub); err != nil {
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
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok || isVRoot || isEntryRoot {
		return -fuse.EACCES
	}
	fs.uploader.CancelByPath(fs.driveID, p)
	// Close any local open SMB2 handles on this path first because WinFsp invokes Unlink()
	// during Cleanup BEFORE Release(), and go-smb2 OpenFile omits FILE_SHARE_DELETE.
	closedHandles := fs.closeHandlesForPath(p, true)
	fs.stageCommits.Wait(p)
	gen := fs.currentConnGen()
	err := ms.share.Remove(sub)
	if err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				err = ms2.share.Remove(sub2)
			}
		}
	}
	rc := mapOSFileErr(err)
	if rc == 0 {
		fs.invalidatePathCache(p)
	} else {
		for _, h := range closedHandles {
			h.mu.Lock()
			h.unlinked = false
			h.mu.Unlock()
		}
		if rc != -fuse.ENOENT {
			applog.Warn("SMB", fs.driveID, "删除文件 %s 失败: %v", p, err)
		}
	}
	return rc
}

func (fs *SMBUnionFS) Utimens(p string, tmsp []fuse.Timespec) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	ms, sub, isVRoot, isEntryRoot, ok := fs.resolve(p)
	if !ok || isVRoot || isEntryRoot {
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
	gen := fs.currentConnGen()
	if err := ms.share.Chtimes(sub, atime, mtime); err != nil && isSMBConnErr(err) {
		if fs.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := fs.resolve(p); ok2 && ms2 != nil {
				_ = ms2.share.Chtimes(sub2, atime, mtime)
			}
		}
	}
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
