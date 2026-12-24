//go:build windows

package vfs

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/winfsp/cgofuse/fuse"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
)

type davEntry struct {
	name    string
	isDir   bool
	size    int64
	modTime time.Time
}

type davHandle struct {
	mu             sync.Mutex
	relPath        string
	writable       bool
	dirty          bool
	tmpFile        *os.File
	stageReadOnly  bool
	stageCommitted bool
	stageMtime     time.Time
	unlinked       bool
	ver            FileVersion
	cursor         ReadCursor
}

// WebDAVFS implements a pure-Go WebDAV WinFsp/FUSE filesystem compatible with Synology, QNAP, Nextcloud, AList, etc.
type WebDAVFS struct {
	fuse.FileSystemBase
	readySignal

	driveID     string
	driveLetter string
	uploader    *upload.Manager
	asyncUpload bool
	baseURL     *url.URL
	username    string
	password    string
	readOnly    bool
	chunks      *ChunkCache
	meta        *MetaCache
	httpClient  *http.Client

	hMu          sync.RWMutex
	nextFH       atomic.Uint64
	byFH         map[uint64]*davHandle
	stageCommits stageCommitTracker
}

func NewWebDAVFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool) (*WebDAVFS, error) {
	rawURL := strings.TrimSpace(cfg.BaseURL)
	if rawURL == "" {
		return nil, fmt.Errorf("请填写 WebDAV 服务地址（例如 http://192.168.1.10:5005/）")
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("WebDAV 地址格式无效: %w", err)
	}
	u.Path = strings.TrimRight(u.Path, "/")

	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
	}
	fs := &WebDAVFS{
		readySignal: newReadySignal(),
		driveID:     cfg.ID,
		driveLetter: config.NormalizeDriveLetter(cfg.DriveLetter),
		uploader:    uploader,
		asyncUpload: asyncUpload,
		baseURL:     u,
		username:    cfg.Username,
		password:    cfg.GetPassword(),
		readOnly:    cfg.ReadOnly,
		chunks:      NewChunkCacheWithDisk(cfg.ID, cacheSizeMB, readAheadKB, disk),
		meta:        NewMetaCache(fileInfoTimeoutMs),
		httpClient:  &http.Client{Transport: tr, Timeout: 0},
		byFH:        make(map[uint64]*davHandle),
	}

	// Verify connectivity & credentials via PROPFIND Depth:0 on root.
	if _, _, err := fs.propfind("/", 0); err != nil {
		return nil, fmt.Errorf("WebDAV 连接测试失败: %w", err)
	}
	return fs, nil
}

func (fs *WebDAVFS) Init() {
	fs.signalReady()
}

func (fs *WebDAVFS) GetCacheStats() CacheStats {
	return fs.chunks.Stats()
}

func (fs *WebDAVFS) ClearCache() {
	fs.chunks.Clear()
	fs.meta.Clear()
}

func (fs *WebDAVFS) HealthCheck() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const body = `<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>`
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", fs.targetURL("/"), strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Depth", "0")
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	if fs.username != "" || fs.password != "" {
		req.SetBasicAuth(fs.username, fs.password)
	}
	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return nil
	}
	return fmt.Errorf("WebDAV 健康检查失败 HTTP %d", resp.StatusCode)
}

func (fs *WebDAVFS) CloseBackend() {
	fs.ClearCache()
	fs.hMu.Lock()
	for id, h := range fs.byFH {
		if h.tmpFile != nil {
			name := h.tmpFile.Name()
			_ = h.tmpFile.Close()
			if !h.stageReadOnly {
				_ = os.Remove(name)
			}
		}
		delete(fs.byFH, id)
	}
	fs.hMu.Unlock()
	if tr, ok := fs.httpClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (fs *WebDAVFS) targetURL(rel string) string {
	clean := path.Clean("/" + strings.ReplaceAll(rel, `\`, "/"))
	u := *fs.baseURL
	if clean == "/" {
		if u.Path == "" {
			u.Path = "/"
		} else {
			u.Path = strings.TrimRight(u.Path, "/") + "/"
		}
		return u.String()
	}
	u.Path = strings.TrimRight(u.Path, "/") + clean
	return u.String()
}

func (fs *WebDAVFS) doReq(method, rel string, body io.Reader, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, fs.targetURL(rel), body)
	if err != nil {
		return nil, err
	}
	if fs.username != "" || fs.password != "" {
		req.SetBasicAuth(fs.username, fs.password)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return fs.httpClient.Do(req)
}

type davMultistatus struct {
	Responses []davResponse `xml:"response"`
}

type davResponse struct {
	Href     string        `xml:"href"`
	Propstat []davPropstat `xml:"propstat"`
}

type davPropstat struct {
	Status string  `xml:"status"`
	Prop   davProp `xml:"prop"`
}

type davProp struct {
	ResourceType   davResType `xml:"resourcetype"`
	ContentLength  string     `xml:"getcontentlength"`
	LastModified   string     `xml:"getlastmodified"`
	QuotaAvailable string     `xml:"quota-available-bytes"`
	QuotaUsed      string     `xml:"quota-used-bytes"`
}

type davResType struct {
	Collection *struct{} `xml:"collection"`
}

func (fs *WebDAVFS) propfind(rel string, depth int) ([]davEntry, *SpaceInfo, error) {
	const body = `<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:quota-available-bytes/><D:quota-used-bytes/></D:prop></D:propfind>`
	resp, err := fs.doReq("PROPFIND", rel, strings.NewReader(body), map[string]string{
		"Depth":        strconv.Itoa(depth),
		"Content-Type": "application/xml; charset=utf-8",
	})
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, nil, os.ErrPermission
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusMultiStatus && resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, nil, err
	}
	var ms davMultistatus
	if err := xml.Unmarshal(raw, &ms); err != nil {
		return nil, nil, err
	}

	reqParsed, _ := url.Parse(fs.targetURL(rel))
	reqPathNorm := strings.TrimRight(reqParsed.Path, "/")
	if reqPathNorm == "" {
		reqPathNorm = "/"
	}

	entries := make([]davEntry, 0, len(ms.Responses))
	var space *SpaceInfo

	for _, r := range ms.Responses {
		var okProp *davProp
		for i := range r.Propstat {
			if strings.Contains(r.Propstat[i].Status, "200") {
				okProp = &r.Propstat[i].Prop
				break
			}
		}
		if okProp == nil {
			continue
		}

		href := strings.TrimSpace(r.Href)
		if u, err := url.Parse(href); err == nil {
			href = u.Path
		}
		if dec, err := url.PathUnescape(href); err == nil {
			href = dec
		}
		hrefNorm := strings.TrimRight(href, "/")
		if hrefNorm == "" {
			hrefNorm = "/"
		}

		if space == nil && (okProp.QuotaAvailable != "" || okProp.QuotaUsed != "") {
			avail, _ := strconv.ParseUint(strings.TrimSpace(okProp.QuotaAvailable), 10, 64)
			used, _ := strconv.ParseUint(strings.TrimSpace(okProp.QuotaUsed), 10, 64)
			if avail > 0 || used > 0 {
				space = &SpaceInfo{
					TotalBytes: avail + used,
					FreeBytes:  avail,
					UsedBytes:  used,
				}
			}
		}

		if depth > 0 && strings.EqualFold(hrefNorm, reqPathNorm) {
			continue
		}
		sz, _ := strconv.ParseInt(strings.TrimSpace(okProp.ContentLength), 10, 64)
		var mt time.Time
		if s := strings.TrimSpace(okProp.LastModified); s != "" {
			if t, err := http.ParseTime(s); err == nil {
				mt = t
			} else if t2, err := time.Parse(time.RFC3339, s); err == nil {
				mt = t2
			}
		}
		name := path.Base(hrefNorm)
		if hrefNorm == "/" {
			name = "/"
		}
		entries = append(entries, davEntry{
			name:    name,
			isDir:   okProp.ResourceType.Collection != nil,
			size:    sz,
			modTime: mt,
		})
	}
	return entries, space, nil
}

func (fs *WebDAVFS) invalidateCache(rel string) {
	fs.chunks.InvalidatePrefix(rel)
	fs.meta.InvalidateTree(rel)
}

func (fs *WebDAVFS) listDirCached(rel string) ([]davEntry, error) {
	clean := path.Clean("/" + strings.ReplaceAll(rel, `\`, "/"))
	if cached, ok := fs.meta.GetDir(clean); ok {
		out := make([]davEntry, 0, len(cached))
		for _, c := range cached {
			out = append(out, davEntry{
				name:    c.Name,
				isDir:   c.IsDir,
				size:    c.Size,
				modTime: time.Unix(0, c.ModifyTimeNs),
			})
		}
		return out, nil
	}
	entries, _, err := fs.propfind(clean, 1)
	if err != nil {
		return nil, err
	}
	cached := make([]CachedAttr, 0, len(entries))
	for _, e := range entries {
		cached = append(cached, CachedAttr{
			Name:         e.name,
			IsDir:        e.isDir,
			Size:         e.size,
			ModifyTimeNs: e.modTime.UnixNano(),
		})
	}
	fs.meta.PutDir(clean, cached)
	return entries, nil
}

func (fs *WebDAVFS) GetSpaceInfo() SpaceInfo {
	_, sp, err := fs.propfind("/", 0)
	if err != nil || sp == nil || sp.TotalBytes == 0 {
		return SpaceInfo{Unlimited: true}
	}
	return *sp
}

func (fs *WebDAVFS) Statfs(p string, stat *fuse.Statfs_t) int {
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

func (fs *WebDAVFS) lookupActiveStage(cleanPath string) (size int64, modTime time.Time, ok bool) {
	target := normalizeCachePath(cleanPath)
	fs.hMu.RLock()
	handles := make([]*davHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	for _, h := range handles {
		h.mu.Lock()
		if h.tmpFile != nil && !h.stageReadOnly && !h.stageCommitted && normalizeCachePath(h.relPath) == target {
			fi, err := h.tmpFile.Stat()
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

func (fs *WebDAVFS) setActiveStageModTime(p string, mtime time.Time) {
	if mtime.IsZero() {
		return
	}
	target := normalizeCachePath(p)
	fs.hMu.RLock()
	handles := make([]*davHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		handles = append(handles, h)
	}
	fs.hMu.RUnlock()

	for _, h := range handles {
		h.mu.Lock()
		if h.tmpFile != nil && !h.stageReadOnly && !h.stageCommitted && normalizeCachePath(h.relPath) == target {
			h.stageMtime = mtime
		}
		h.mu.Unlock()
	}
}

func (fs *WebDAVFS) Getattr(p string, stat *fuse.Stat_t, fh uint64) int {
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			if h.tmpFile != nil {
				fi, err := h.tmpFile.Stat()
				mt := h.stageMtime
				h.mu.Unlock()
				if err == nil {
					if mt.IsZero() {
						mt = fi.ModTime()
					}
					fillPosixStat(stat, false, fi.Size(), mt, fs.readOnly)
					return 0
				}
			} else {
				h.mu.Unlock()
			}
		}
	}

	clean := path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	if clean == "/" {
		fillPosixStat(stat, true, 0, time.Now(), fs.readOnly)
		return 0
	}

	if sz, mt, active := fs.lookupActiveStage(clean); active {
		fillPosixStat(stat, false, sz, mt, fs.readOnly)
		return 0
	}

	if pend, ok := fs.uploader.LookupPending(fs.driveID, clean); ok {
		fillPosixStat(stat, false, pend.Size, pend.ModTime, fs.readOnly)
		return 0
	}

	if ca, exists, hit := fs.meta.GetAttr(clean); hit {
		if !exists {
			return -fuse.ENOENT
		}
		fillPosixStat(stat, ca.IsDir, ca.Size, time.Unix(0, ca.ModifyTimeNs), fs.readOnly)
		return 0
	}

	// Fast lookup in parent cached directory listing
	parent := path.Dir(clean)
	base := path.Base(clean)
	if entries, err := fs.listDirCached(parent); err == nil {
		for _, e := range entries {
			if strings.EqualFold(e.name, base) {
				fillPosixStat(stat, e.isDir, e.size, e.modTime, fs.readOnly)
				return 0
			}
		}
		fs.meta.PutNotFound(clean)
		return -fuse.ENOENT
	}

	entries, _, err := fs.propfind(clean, 0)
	if err != nil {
		return mapOSFileErr(err)
	}
	if len(entries) == 0 {
		return -fuse.ENOENT
	}
	fillPosixStat(stat, entries[0].isDir, entries[0].size, entries[0].modTime, fs.readOnly)
	return 0
}

func (fs *WebDAVFS) Opendir(p string) (int, uint64) {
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

func (fs *WebDAVFS) Readdir(p string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	fill(".", nil, 0)
	fill("..", nil, 0)
	entries, err := fs.listDirCached(p)
	if err != nil {
		return mapOSFileErr(err)
	}
	pendingList := fs.uploader.ListPendingInDir(fs.driveID, p)
	pendingByName := make(map[string]upload.PendingFile, len(pendingList))
	for _, pf := range pendingList {
		pendingByName[strings.ToLower(pf.Name)] = pf
	}
	emitted := make(map[string]struct{}, len(pendingList))
	for _, e := range entries {
		low := strings.ToLower(e.name)
		if pf, isPend := pendingByName[low]; isPend {
			emitted[low] = struct{}{}
			var st fuse.Stat_t
			fillPosixStat(&st, false, pf.Size, pf.ModTime, fs.readOnly)
			if !fill(e.name, &st, 0) {
				return 0
			}
			continue
		}
		var st fuse.Stat_t
		fillPosixStat(&st, e.isDir, e.size, e.modTime, fs.readOnly)
		if !fill(e.name, &st, 0) {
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

func (fs *WebDAVFS) Releasedir(p string, fh uint64) int { return 0 }

func (fs *WebDAVFS) Mkdir(p string, mode uint32) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	resp, err := fs.doReq("MKCOL", p, nil, nil)
	if err != nil {
		return -fuse.EIO
	}
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		fs.invalidateCache(p)
		return 0
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		return -fuse.EEXIST
	}
	return -fuse.EIO
}

func (fs *WebDAVFS) Rmdir(p string) int {
	return fs.Unlink(p)
}

func (fs *WebDAVFS) Create(p string, flags int, mode uint32) (int, uint64) {
	if fs.readOnly {
		return -fuse.EROFS, ^uint64(0)
	}
	if (flags & fuse.O_EXCL) != 0 {
		var st fuse.Stat_t
		if fs.Getattr(p, &st, ^uint64(0)) == 0 {
			return -fuse.EEXIST, ^uint64(0)
		}
	}
	resp, err := fs.doReq("PUT", p, bytes.NewReader(nil), map[string]string{"Content-Length": "0"})
	if err != nil {
		return -fuse.EIO, ^uint64(0)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return -fuse.EIO, ^uint64(0)
	}
	fs.invalidateCache(p)
	return fs.openCommon(p, flags|fuse.O_RDWR)
}

func (fs *WebDAVFS) Open(p string, flags int) (int, uint64) {
	return fs.openCommon(p, flags)
}

func (fs *WebDAVFS) openCommon(p string, flags int) (int, uint64) {
	acc := flags & fuse.O_ACCMODE
	writable := acc == fuse.O_WRONLY || acc == fuse.O_RDWR || (flags&fuse.O_TRUNC) != 0
	if fs.readOnly && writable {
		return -fuse.EROFS, ^uint64(0)
	}

	cleanPath := path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	if !writable {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, cleanPath); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				fh := fs.nextFH.Add(1)
				fs.hMu.Lock()
				fs.byFH[fh] = &davHandle{
					relPath:       cleanPath,
					writable:      false,
					tmpFile:       sf,
					stageReadOnly: true,
				}
				fs.hMu.Unlock()
				return 0, fh
			}
		}
	}
	var ver FileVersion
	if (flags & fuse.O_TRUNC) == 0 {
		if ca, exists, hit := fs.meta.GetAttr(cleanPath); hit && exists && !ca.IsDir {
			ver = FileVersion{MtimeNs: ca.ModifyTimeNs, Size: ca.Size, Valid: true}
			fs.chunks.ValidateFile(cleanPath, ver)
		} else if entries, _, err := fs.propfind(cleanPath, 0); err == nil && len(entries) > 0 && !entries[0].isDir {
			ver = FileVersion{MtimeNs: entries[0].modTime.UnixNano(), Size: entries[0].size, Valid: true}
			fs.chunks.ValidateFile(cleanPath, ver)
			fs.meta.PutAttr(cleanPath, CachedAttr{
				Name:         entries[0].name,
				IsDir:        false,
				Size:         entries[0].size,
				ModifyTimeNs: ver.MtimeNs,
			})
		}
	} else {
		fs.chunks.InvalidateFile(cleanPath)
		fs.meta.Invalidate(cleanPath)
	}

	h := &davHandle{
		relPath:  cleanPath,
		writable: writable,
		ver:      ver,
	}
	if (flags & fuse.O_TRUNC) != 0 {
		if err := fs.ensureTmpFile(h, true); err != nil {
			return -fuse.EIO, ^uint64(0)
		}
		h.dirty = true
	}

	fh := fs.nextFH.Add(1)
	fs.hMu.Lock()
	fs.byFH[fh] = h
	fs.hMu.Unlock()
	return 0, fh
}

func (fs *WebDAVFS) ensureTmpFile(h *davHandle, empty bool) error {
	if h.tmpFile != nil {
		return nil
	}
	tmp, _, err := CreateStageFile("dav")
	if err != nil {
		return err
	}
	if !empty {
		resp, err := fs.doReq("GET", h.relPath, nil, nil)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				_, _ = io.Copy(tmp, resp.Body)
			}
			resp.Body.Close()
		}
	}
	h.tmpFile = tmp
	return nil
}

func (fs *WebDAVFS) uploadStageToWebDAV(ctx context.Context, relPath, stagePath string, onProgress func(int64)) error {
	src, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	var body io.Reader = src
	if onProgress != nil || ctx != nil {
		body = &progressReader{ctx: ctx, r: src, onProgress: onProgress}
	}
	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, "PUT", fs.targetURL(relPath), body)
	if err != nil {
		return err
	}
	req.ContentLength = fi.Size()
	if fs.username != "" || fs.password != "" {
		req.SetBasicAuth(fs.username, fs.password)
	}
	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("WebDAV PUT failed HTTP %d", resp.StatusCode)
	}
	fs.invalidateCache(relPath)
	return nil
}

func (fs *WebDAVFS) uploadTmp(h *davHandle) error {
	if h.tmpFile == nil || !h.dirty || h.stageReadOnly {
		return nil
	}
	if _, err := h.tmpFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	fi, err := h.tmpFile.Stat()
	if err != nil {
		return err
	}
	req, err := http.NewRequest("PUT", fs.targetURL(h.relPath), h.tmpFile)
	if err != nil {
		return err
	}
	req.ContentLength = fi.Size()
	if fs.username != "" || fs.password != "" {
		req.SetBasicAuth(fs.username, fs.password)
	}
	resp, err := fs.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("WebDAV PUT failed HTTP %d", resp.StatusCode)
	}
	h.dirty = false
	fs.invalidateCache(h.relPath)
	return nil
}

func (fs *WebDAVFS) Read(p string, buff []byte, ofst int64, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return -fuse.EBADF
	}

	h.mu.Lock()
	if h.tmpFile != nil {
		n, err := h.tmpFile.ReadAt(buff, ofst)
		h.mu.Unlock()
		if err != nil && err != io.EOF {
			return -fuse.EIO
		}
		return n
	}
	stageCommitted := h.stageCommitted
	relPath := h.relPath
	h.mu.Unlock()
	if stageCommitted {
		if pend, ok := fs.uploader.LookupPending(fs.driveID, relPath); ok {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				n, rErr := sf.ReadAt(buff, ofst)
				_ = sf.Close()
				if rErr != nil && rErr != io.EOF {
					return -fuse.EIO
				}
				return n
			}
		}
	}

	return fs.chunks.Read(h.relPath, h.ver, buff, ofst, &h.cursor, func(dst []byte, off int64) (int, int) {
		end := off + int64(len(dst)) - 1
		resp, err := fs.doReq("GET", h.relPath, nil, map[string]string{
			"Range": fmt.Sprintf("bytes=%d-%d", off, end),
		})
		if err != nil {
			return 0, -fuse.EIO
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			return 0, 0
		}
		if resp.StatusCode == http.StatusNotFound {
			return 0, -fuse.ENOENT
		}
		if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
			return 0, -fuse.EIO
		}
		if resp.StatusCode == http.StatusOK && off > 0 {
			if _, err := io.CopyN(io.Discard, resp.Body, off); err != nil {
				if err == io.EOF {
					return 0, 0
				}
				return 0, -fuse.EIO
			}
		}
		n, err := io.ReadFull(resp.Body, dst)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return n, 0
		}
		if err != nil {
			return 0, -fuse.EIO
		}
		return n, 0
	})
}

func (fs *WebDAVFS) Write(p string, buff []byte, ofst int64, fh uint64) int {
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
	defer h.mu.Unlock()
	if err := fs.ensureTmpFile(h, false); err != nil {
		return -fuse.EIO
	}
	n, err := h.tmpFile.WriteAt(buff, ofst)
	if err != nil {
		return -fuse.EIO
	}
	h.dirty = true
	h.ver.Valid = false
	fs.chunks.InvalidateFile(h.relPath)
	fs.meta.Invalidate(h.relPath)
	return n
}

func (fs *WebDAVFS) flushActiveStageForPath(p string) {
	norm := normalizeCachePath(p)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	fs.hMu.RLock()
	var targets []*davHandle
	for _, h := range fs.byFH {
		h.mu.Lock()
		hp := normalizeCachePath(h.relPath)
		hasStage := h.tmpFile != nil && !h.stageReadOnly && !h.stageCommitted && h.dirty && !h.unlinked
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

func (fs *WebDAVFS) markStageUnlinkedForPath(p string) {
	norm := normalizeCachePath(p)
	fs.hMu.RLock()
	all := make([]*davHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()
	for _, h := range all {
		h.mu.Lock()
		if normalizeCachePath(h.relPath) == norm {
			h.unlinked = true
			if h.tmpFile != nil && !h.stageReadOnly && !h.stageCommitted {
				tf := h.tmpFile
				name := tf.Name()
				h.tmpFile = nil
				h.dirty = false
				h.stageCommitted = true
				h.mu.Unlock()
				_ = tf.Close()
				_ = os.Remove(name)
				continue
			}
		}
		h.mu.Unlock()
	}
}

func (fs *WebDAVFS) updateMovedHandlePaths(oldp, newp string) {
	oldNorm := normalizeCachePath(oldp)
	oldPrefix := oldNorm
	if !strings.HasSuffix(oldPrefix, "/") {
		oldPrefix += "/"
	}
	cleanNew := path.Clean("/" + strings.ReplaceAll(newp, `\`, "/"))
	cleanOld := path.Clean("/" + strings.ReplaceAll(oldp, `\`, "/"))
	fs.hMu.RLock()
	all := make([]*davHandle, 0, len(fs.byFH))
	for _, h := range fs.byFH {
		all = append(all, h)
	}
	fs.hMu.RUnlock()
	for _, h := range all {
		h.mu.Lock()
		hp := normalizeCachePath(h.relPath)
		if hp == oldNorm {
			h.relPath = cleanNew
			h.ver.Valid = false
		} else if strings.HasPrefix(hp, oldPrefix) {
			normNew := strings.TrimRight(cleanNew, "/")
			normOld := strings.TrimRight(cleanOld, "/")
			if len(h.relPath) >= len(normOld) {
				h.relPath = normNew + h.relPath[len(normOld):]
			}
			h.ver.Valid = false
		}
		h.mu.Unlock()
	}
}

func (fs *WebDAVFS) commitStageHandle(h *davHandle) int {
	h.mu.Lock()
	if h.tmpFile == nil || h.stageReadOnly || h.stageCommitted || !h.dirty {
		h.mu.Unlock()
		return 0
	}
	if h.unlinked {
		tf := h.tmpFile
		name := tf.Name()
		h.tmpFile = nil
		h.dirty = false
		h.stageCommitted = true
		h.mu.Unlock()
		_ = tf.Close()
		_ = os.Remove(name)
		return 0
	}
	rel := h.relPath
	finishCommit := fs.stageCommits.Begin(rel)
	name := h.tmpFile.Name()
	if fs.asyncUpload && fs.uploader != nil &&
		!IsSyncOnlyFileName(rel) && !fs.uploader.IsPanelUploading(fs.driveLetter, rel) {
		if fi, err := h.tmpFile.Stat(); err == nil && fi.Size() > AsyncUploadThresholdBytes {
			size := fi.Size()
			modTime := h.stageMtime
			if modTime.IsZero() {
				modTime = fi.ModTime()
			}
			_ = h.tmpFile.Close()
			h.tmpFile = nil
			h.dirty = false
			h.stageCommitted = true
			h.mu.Unlock()
			defer finishCommit()
			if _, eErr := fs.uploader.EnqueueStagedUpload(upload.StagedUploadReq{
				DriveID:     fs.driveID,
				DriveLetter: fs.driveLetter,
				RelPath:     rel,
				StagePath:   name,
				TotalBytes:  size,
				ModTime:     modTime,
				UploadFn: func(ctx context.Context, targetRel, stagePath string, onProgress func(int64)) error {
					return fs.uploadStageToWebDAV(ctx, targetRel, stagePath, onProgress)
				},
				OnDone: func(targetRel string, success bool) {
					fs.invalidateCache(targetRel)
				},
			}); eErr == nil {
				fs.invalidateCache(rel)
				return 0
			}
			err := fs.uploadStageToWebDAV(context.Background(), rel, name, nil)
			_ = os.Remove(name)
			if err != nil {
				return -fuse.EIO
			}
			return 0
		}
	}
	err := fs.uploadTmp(h)
	h.mu.Unlock()
	finishCommit()
	if err != nil {
		return -fuse.EIO
	}
	return 0
}

func (fs *WebDAVFS) Flush(p string, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	return fs.commitStageHandle(h)
}

func (fs *WebDAVFS) Fsync(p string, datasync bool, fh uint64) int {
	fs.hMu.RLock()
	h, ok := fs.byFH[fh]
	fs.hMu.RUnlock()
	if !ok {
		return 0
	}
	h.mu.Lock()
	if h.tmpFile != nil && !h.stageReadOnly {
		_ = h.tmpFile.Sync()
	}
	h.mu.Unlock()
	return 0
}

func (fs *WebDAVFS) Release(p string, fh uint64) int {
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
	defer h.mu.Unlock()
	if h.tmpFile != nil {
		if h.stageReadOnly {
			_ = h.tmpFile.Close()
			h.tmpFile = nil
			return 0
		}
		name := h.tmpFile.Name()
		_ = h.tmpFile.Close()
		h.tmpFile = nil
		_ = os.Remove(name)
	}
	return 0
}

func (fs *WebDAVFS) Truncate(p string, size int64, fh uint64) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	if fh != ^uint64(0) && fh != 0 {
		fs.hMu.RLock()
		h, ok := fs.byFH[fh]
		fs.hMu.RUnlock()
		if ok {
			h.mu.Lock()
			defer h.mu.Unlock()
			if err := fs.ensureTmpFile(h, size == 0); err != nil {
				return -fuse.EIO
			}
			if err := h.tmpFile.Truncate(size); err != nil {
				return -fuse.EIO
			}
			h.dirty = true
			return 0
		}
	}
	if size == 0 {
		resp, err := fs.doReq("PUT", p, bytes.NewReader(nil), map[string]string{"Content-Length": "0"})
		if err != nil {
			return -fuse.EIO
		}
		resp.Body.Close()
		fs.invalidateCache(p)
		return 0
	}
	return 0
}

func (fs *WebDAVFS) Rename(oldp, newp string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	fs.flushActiveStageForPath(oldp)
	renamedPend, wasRunning := fs.uploader.RenamePending(fs.driveID, oldp, newp, fs.driveLetter)
	if wasRunning {
		time.Sleep(80 * time.Millisecond)
	}
	resp, err := fs.doReq("MOVE", oldp, nil, map[string]string{
		"Destination": fs.targetURL(newp),
		"Overwrite":   "T",
	})
	if err != nil {
		if renamedPend {
			fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
		}
		return -fuse.EIO
	}
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		fs.updateMovedHandlePaths(oldp, newp)
		fs.invalidateCache(oldp)
		fs.invalidateCache(newp)
		return 0
	}
	if renamedPend && resp.StatusCode == http.StatusNotFound {
		fs.updateMovedHandlePaths(oldp, newp)
		fs.invalidateCache(oldp)
		fs.invalidateCache(newp)
		return 0
	}
	if renamedPend {
		fs.uploader.RenamePending(fs.driveID, newp, oldp, fs.driveLetter)
	}
	return -fuse.EIO
}

func (fs *WebDAVFS) Unlink(p string) int {
	if fs.readOnly {
		return -fuse.EROFS
	}
	fs.markStageUnlinkedForPath(p)
	fs.uploader.CancelByPath(fs.driveID, p)
	fs.stageCommits.Wait(p)
	resp, err := fs.doReq("DELETE", p, nil, nil)
	if err != nil {
		return -fuse.EIO
	}
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusNotFound {
		fs.invalidateCache(p)
		return 0
	}
	return -fuse.EIO
}

func (fs *WebDAVFS) Access(p string, mask uint32) int {
	if fs.readOnly && (mask&02) != 0 {
		return -fuse.EROFS
	}
	return 0
}
func (fs *WebDAVFS) Chmod(p string, mode uint32) int            { return 0 }
func (fs *WebDAVFS) Chown(p string, uid uint32, gid uint32) int { return 0 }
func (fs *WebDAVFS) Chflags(p string, flags uint32) int         { return 0 }
func (fs *WebDAVFS) Utimens(p string, tmsp []fuse.Timespec) int {
	if len(tmsp) >= 2 && tmsp[1].Sec > 0 {
		mt := time.Unix(tmsp[1].Sec, tmsp[1].Nsec)
		fs.setActiveStageModTime(p, mt)
		fs.uploader.UpdatePendingModTime(fs.driveID, p, mt)
	}
	return 0
}
func (fs *WebDAVFS) Setcrtime(p string, tmsp fuse.Timespec) int { return 0 }
