package vfs

import (
	"container/list"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ChunkBlockSize    = 64 * 1024 // 64 KB aligned blocks to avoid random-read amplification (e.g. PPTX/ZIP)
	DefaultCacheMB    = 128       // Default per-mount LRU read cache size in MB
	MaxCacheMB        = 2048      // Maximum configurable read cache size in MB
	MaxSeqFetchBlocks = 8         // Up to 512 KB per sequential read burst
)

// FileVersion identifies an immutable snapshot of a file's contents via server-authoritative mtime + size.
type FileVersion struct {
	MtimeNs int64
	Size    int64
	Valid   bool
}

// CacheStats reports live memory usage and hit/miss counters for the client UI.
type CacheStats struct {
	UsedBytes  int64  `json:"used_bytes"`
	MaxBytes   int64  `json:"max_bytes"`
	BlockCount int    `json:"block_count"`
	HitCount   uint64 `json:"hit_count"`
	MissCount  uint64 `json:"miss_count"`
}

// ReadCursor tracks per-handle sequential read locality to switch cleanly between
// 64 KB random-seek fetches and multi-block sequential prefetching.
type ReadCursor struct {
	mu       sync.Mutex
	lastEnd  int64
	seqCount int
}

type chunkKey struct {
	path string
	idx  int64
}

type chunkEntry struct {
	key  chunkKey
	ver  FileVersion
	data []byte
	elem *list.Element
}

type cachedFileState struct {
	ver    FileVersion
	gen    uint64
	blocks map[int64]*chunkEntry
}

// ChunkCache is a shared, cross-handle LRU 64 KB block cache validated by (path, MtimeNs, Size).
// It eliminates ZIP/PPTX random-seek read amplification and Defender/Explorer/Office reopen re-downloads
// while guaranteeing zero stale reads whenever a file changes remotely or locally.
type ChunkCache struct {
	mu         sync.Mutex
	driveKey   string
	disk       *DiskCache
	maxBytes   int64
	seqBlocks  int
	totalBytes int64
	lru        *list.List // front = MRU, back = LRU
	files      map[string]*cachedFileState
	genSeq     uint64

	hits   atomic.Uint64
	misses atomic.Uint64
}

func NewChunkCache(maxMB int, readAheadKB int) *ChunkCache {
	return NewChunkCacheWithDisk("", maxMB, readAheadKB, nil)
}

func NewChunkCacheWithDisk(driveKey string, maxMB int, readAheadKB int, disk *DiskCache) *ChunkCache {
	if maxMB < 0 {
		maxMB = 0
	}
	if maxMB > MaxCacheMB {
		maxMB = MaxCacheMB
	}
	seqBlocks := 4 // 256 KB default sequential burst
	if readAheadKB <= 0 {
		seqBlocks = 1
	} else {
		seqBlocks = readAheadKB / (ChunkBlockSize / 1024)
		if seqBlocks < 1 {
			seqBlocks = 1
		}
		if seqBlocks > MaxSeqFetchBlocks {
			seqBlocks = MaxSeqFetchBlocks
		}
	}
	return &ChunkCache{
		driveKey:  driveKey,
		disk:      disk,
		maxBytes:  int64(maxMB) * 1024 * 1024,
		seqBlocks: seqBlocks,
		lru:       list.New(),
		files:     make(map[string]*cachedFileState),
	}
}

func normalizeCachePath(p string) string {
	clean := path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	return strings.ToLower(clean)
}

func (c *ChunkCache) Enabled() bool {
	return c != nil && (c.maxBytes > 0 || (c.disk != nil && c.disk.Enabled()))
}

// ValidateFile checks whether cached blocks for relPath still match the latest server FileVersion.
// If the file changed (different MtimeNs or Size), all stale blocks are immediately evicted.
func (c *ChunkCache) ValidateFile(relPath string, ver FileVersion) {
	if !c.Enabled() || !ver.Valid {
		return
	}
	norm := normalizeCachePath(relPath)
	c.mu.Lock()
	defer c.mu.Unlock()

	fs, ok := c.files[norm]
	if !ok {
		c.genSeq++
		c.files[norm] = &cachedFileState{
			ver:    ver,
			gen:    c.genSeq,
			blocks: make(map[int64]*chunkEntry),
		}
		return
	}
	if fs.ver != ver {
		c.evictFileLocked(norm, fs)
		c.genSeq++
		c.files[norm] = &cachedFileState{
			ver:    ver,
			gen:    c.genSeq,
			blocks: make(map[int64]*chunkEntry),
		}
	}
}

// InvalidateFile immediately purges all cached blocks for relPath and bumps its generation
// so any concurrent in-flight remote reads will not re-insert stale bytes.
func (c *ChunkCache) InvalidateFile(relPath string) {
	if c == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	if fs, ok := c.files[norm]; ok {
		c.evictFileLocked(norm, fs)
	}
	c.genSeq++
}

// InvalidatePrefix removes cached blocks for relPath and any descendants (used on directory Rename/Rmdir).
func (c *ChunkCache) InvalidatePrefix(relPath string) {
	if c == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, fs := range c.files {
		if k == norm || strings.HasPrefix(k, prefix) {
			c.evictFileLocked(k, fs)
		}
	}
	c.genSeq++
}

// Clear drops every cached block across the mount.
func (c *ChunkCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Init()
	c.files = make(map[string]*cachedFileState)
	c.totalBytes = 0
	c.genSeq++
}

func (c *ChunkCache) Stats() CacheStats {
	if c == nil {
		return CacheStats{}
	}
	c.mu.Lock()
	st := CacheStats{
		UsedBytes:  c.totalBytes,
		MaxBytes:   c.maxBytes,
		BlockCount: c.lru.Len(),
		HitCount:   c.hits.Load(),
		MissCount:  c.misses.Load(),
	}
	c.mu.Unlock()
	return st
}

func (c *ChunkCache) evictFileLocked(norm string, fs *cachedFileState) {
	for _, ce := range fs.blocks {
		if ce.elem != nil {
			c.lru.Remove(ce.elem)
			ce.elem = nil
		}
		c.totalBytes -= int64(len(ce.data))
	}
	if c.totalBytes < 0 {
		c.totalBytes = 0
	}
	delete(c.files, norm)
}

func (c *ChunkCache) getBlock(norm string, ver FileVersion, idx int64) ([]byte, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	fs, ok := c.files[norm]
	if !ok {
		c.genSeq++
		fs = &cachedFileState{
			ver:    ver,
			gen:    c.genSeq,
			blocks: make(map[int64]*chunkEntry),
		}
		c.files[norm] = fs
		return nil, fs.gen, false
	}
	if fs.ver != ver {
		c.evictFileLocked(norm, fs)
		c.genSeq++
		fs = &cachedFileState{
			ver:    ver,
			gen:    c.genSeq,
			blocks: make(map[int64]*chunkEntry),
		}
		c.files[norm] = fs
		return nil, fs.gen, false
	}
	if ce, exists := fs.blocks[idx]; exists {
		c.lru.MoveToFront(ce.elem)
		return ce.data, fs.gen, true
	}
	return nil, fs.gen, false
}

func (c *ChunkCache) putBlocks(norm string, ver FileVersion, expectedGen uint64, startIdx int64, raw []byte) {
	if len(raw) == 0 || c.maxBytes <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	fs, ok := c.files[norm]
	if !ok || fs.gen != expectedGen || fs.ver != ver {
		return
	}

	for off, idx := 0, startIdx; off < len(raw); off, idx = off+ChunkBlockSize, idx+1 {
		end := off + ChunkBlockSize
		if end > len(raw) {
			end = len(raw)
		}
		part := make([]byte, end-off)
		copy(part, raw[off:end])

		if old, exists := fs.blocks[idx]; exists {
			c.totalBytes -= int64(len(old.data))
			old.data = part
			c.totalBytes += int64(len(part))
			c.lru.MoveToFront(old.elem)
		} else {
			ce := &chunkEntry{
				key:  chunkKey{path: norm, idx: idx},
				ver:  ver,
				data: part,
			}
			ce.elem = c.lru.PushFront(ce)
			fs.blocks[idx] = ce
			c.totalBytes += int64(len(part))
		}
	}

	for c.totalBytes > c.maxBytes && c.lru.Len() > 0 {
		tail := c.lru.Back()
		if tail == nil {
			break
		}
		ce := tail.Value.(*chunkEntry)
		c.lru.Remove(tail)
		ce.elem = nil
		c.totalBytes -= int64(len(ce.data))
		if owner, ok := c.files[ce.key.path]; ok {
			delete(owner.blocks, ce.key.idx)
			if len(owner.blocks) == 0 {
				delete(c.files, ce.key.path)
			}
		}
	}
	if c.totalBytes < 0 {
		c.totalBytes = 0
	}
}

// Read serves dst at offset from aligned 64 KB cached blocks when valid, or fetches from remote via fetchFn.
// Random seeks fetch exactly 1 aligned 64 KB block (zero read-amplification thrashing), while sequential streams
// automatically expand fetch bursts up to seqBlocks (256-512 KB) to saturate link bandwidth.
func (c *ChunkCache) Read(relPath string, ver FileVersion, dst []byte, offset int64, cursor *ReadCursor, fetchFn func(buf []byte, off int64) (int, int)) int {
	if len(dst) == 0 {
		return 0
	}
	if offset < 0 {
		n, rc := fetchFn(dst, offset)
		if rc != 0 {
			return rc
		}
		return n
	}
	if !c.Enabled() || !ver.Valid {
		n, rc := fetchFn(dst, offset)
		if rc != 0 {
			return rc
		}
		return n
	}
	if ver.Size >= 0 && offset >= ver.Size {
		return 0
	}

	norm := normalizeCachePath(relPath)

	isSeq := false
	if cursor != nil {
		cursor.mu.Lock()
		if cursor.lastEnd > 0 && (offset == cursor.lastEnd || (offset > cursor.lastEnd && offset-cursor.lastEnd <= ChunkBlockSize)) {
			cursor.seqCount++
		} else if offset == 0 {
			cursor.seqCount = 1
		} else {
			cursor.seqCount = 0
		}
		if cursor.seqCount >= 2 {
			isSeq = true
		}
		cursor.mu.Unlock()
	}

	total := 0
	curOff := offset

	for total < len(dst) {
		if ver.Size >= 0 && curOff >= ver.Size {
			break
		}
		blockIdx := curOff / ChunkBlockSize
		inBlockOff := int(curOff % ChunkBlockSize)

		data, gen, hit := c.getBlock(norm, ver, blockIdx)
		if hit {
			c.hits.Add(1)
			if inBlockOff >= len(data) {
				break
			}
			n := copy(dst[total:], data[inBlockOff:])
			total += n
			curOff += int64(n)
			if len(data) < ChunkBlockSize && inBlockOff+n >= len(data) {
				break
			}
			continue
		}

		// L2 persistent SSD cache check before hitting network
		if c.disk != nil && c.disk.Enabled() {
			if diskData, dHit := c.disk.Get(c.driveKey, norm, ver, blockIdx); dHit {
				c.hits.Add(1)
				if c.maxBytes > 0 {
					c.putBlocks(norm, ver, gen, blockIdx, diskData)
				}
				if inBlockOff >= len(diskData) {
					break
				}
				n := copy(dst[total:], diskData[inBlockOff:])
				total += n
				curOff += int64(n)
				if len(diskData) < ChunkBlockSize && inBlockOff+n >= len(diskData) {
					break
				}
				continue
			}
		}

		c.misses.Add(1)
		blockOff := blockIdx * ChunkBlockSize
		fetchBlocks := 1
		if isSeq && c.seqBlocks > fetchBlocks {
			fetchBlocks = c.seqBlocks
		}
		remain := len(dst) - total
		neededBytes := inBlockOff + remain
		neededBlocks := (neededBytes + ChunkBlockSize - 1) / ChunkBlockSize
		if neededBlocks > fetchBlocks {
			fetchBlocks = neededBlocks
		}
		if fetchBlocks > MaxSeqFetchBlocks {
			fetchBlocks = MaxSeqFetchBlocks
		}

		fetchLen := fetchBlocks * ChunkBlockSize
		if ver.Size > blockOff {
			remFile := ver.Size - blockOff
			if remFile < int64(fetchLen) {
				fetchLen = int(remFile)
			}
		}
		if fetchLen <= 0 {
			break
		}

		buf := make([]byte, fetchLen)
		n, rc := fetchFn(buf, blockOff)
		if rc != 0 {
			if total > 0 {
				break
			}
			return rc
		}
		if n <= 0 {
			break
		}

		c.putBlocks(norm, ver, gen, blockIdx, buf[:n])
		if c.disk != nil && c.disk.Enabled() {
			for off, idx := 0, blockIdx; off < n; off, idx = off+ChunkBlockSize, idx+1 {
				end := off + ChunkBlockSize
				if end > n {
					end = n
				}
				c.disk.PutAsync(c.driveKey, norm, ver, idx, buf[off:end])
			}
		}

		if inBlockOff >= n {
			break
		}
		copied := copy(dst[total:], buf[inBlockOff:n])
		total += copied
		curOff += int64(copied)
		if n < fetchLen {
			break
		}
	}

	if cursor != nil {
		cursor.mu.Lock()
		cursor.lastEnd = offset + int64(total)
		cursor.mu.Unlock()
	}
	return total
}

// CachedAttr holds protocol-neutral file/dir metadata cached briefly in client RAM.
type CachedAttr struct {
	Name           string
	IsDir          bool
	Size           int64
	Attributes     uint32
	CreationTimeNs int64
	AccessTimeNs   int64
	ModifyTimeNs   int64
}

type metaAttrEntry struct {
	found   bool
	attr    CachedAttr
	expires time.Time
}

type metaDirEntry struct {
	entries []CachedAttr
	expires time.Time
}

// MetaCache provides short-TTL attribute, directory listing, and negative (ENOENT) caching
// so Office/Explorer startup probes do not flood the network with redundant Getattr/Readdir RPCs.
type MetaCache struct {
	mu     sync.RWMutex
	ttl    time.Duration
	negTTL time.Duration
	attrs  map[string]metaAttrEntry
	dirs   map[string]metaDirEntry
}

func NewMetaCache(ttlMs int) *MetaCache {
	if ttlMs <= 0 {
		return nil
	}
	ttl := time.Duration(ttlMs) * time.Millisecond
	negTTL := ttl
	if negTTL > time.Second {
		negTTL = time.Second
	}
	return &MetaCache{
		ttl:    ttl,
		negTTL: negTTL,
		attrs:  make(map[string]metaAttrEntry),
		dirs:   make(map[string]metaDirEntry),
	}
}

func (m *MetaCache) GetAttr(relPath string) (CachedAttr, bool, bool) {
	if m == nil {
		return CachedAttr{}, false, false
	}
	norm := normalizeCachePath(relPath)
	m.mu.RLock()
	e, ok := m.attrs[norm]
	m.mu.RUnlock()
	if !ok {
		return CachedAttr{}, false, false
	}
	if time.Now().After(e.expires) {
		return CachedAttr{}, false, false
	}
	return e.attr, e.found, true
}

func (m *MetaCache) PutAttr(relPath string, attr CachedAttr) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	m.mu.Lock()
	if len(m.attrs) > 8192 {
		m.attrs = make(map[string]metaAttrEntry)
	}
	m.attrs[norm] = metaAttrEntry{
		found:   true,
		attr:    attr,
		expires: time.Now().Add(m.ttl),
	}
	m.mu.Unlock()
}

func (m *MetaCache) PutNotFound(relPath string) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	m.mu.Lock()
	if len(m.attrs) > 8192 {
		m.attrs = make(map[string]metaAttrEntry)
	}
	m.attrs[norm] = metaAttrEntry{
		found:   false,
		expires: time.Now().Add(m.negTTL),
	}
	m.mu.Unlock()
}

func (m *MetaCache) GetDir(dirPath string) ([]CachedAttr, bool) {
	if m == nil {
		return nil, false
	}
	norm := normalizeCachePath(dirPath)
	m.mu.RLock()
	e, ok := m.dirs[norm]
	m.mu.RUnlock()
	if !ok || time.Now().After(e.expires) {
		return nil, false
	}
	return e.entries, true
}

func (m *MetaCache) PutDir(dirPath string, entries []CachedAttr) {
	if m == nil {
		return
	}
	normDir := normalizeCachePath(dirPath)
	exp := time.Now().Add(m.ttl)
	cp := make([]CachedAttr, len(entries))
	copy(cp, entries)

	m.mu.Lock()
	if len(m.dirs) > 512 {
		m.dirs = make(map[string]metaDirEntry)
	}
	if len(m.attrs) > 8192 {
		m.attrs = make(map[string]metaAttrEntry)
	}
	m.dirs[normDir] = metaDirEntry{entries: cp, expires: exp}
	for _, e := range cp {
		if e.Name == "" || e.Name == "." || e.Name == ".." {
			continue
		}
		child := path.Join(normDir, strings.ToLower(e.Name))
		m.attrs[child] = metaAttrEntry{found: true, attr: e, expires: exp}
	}
	m.mu.Unlock()
}

func (m *MetaCache) Invalidate(relPath string) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	parent := path.Dir(norm)
	m.mu.Lock()
	delete(m.attrs, norm)
	delete(m.dirs, norm)
	delete(m.dirs, parent)
	delete(m.attrs, parent)
	m.mu.Unlock()
}

func (m *MetaCache) InvalidateTree(relPath string) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	parent := path.Dir(norm)
	prefix := norm
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	m.mu.Lock()
	delete(m.attrs, norm)
	delete(m.dirs, norm)
	delete(m.dirs, parent)
	delete(m.attrs, parent)
	for k := range m.attrs {
		if strings.HasPrefix(k, prefix) {
			delete(m.attrs, k)
		}
	}
	for k := range m.dirs {
		if strings.HasPrefix(k, prefix) {
			delete(m.dirs, k)
		}
	}
	m.mu.Unlock()
}

func (m *MetaCache) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.attrs = make(map[string]metaAttrEntry)
	m.dirs = make(map[string]metaDirEntry)
	m.mu.Unlock()
}
