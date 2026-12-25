package vfs

import (
	"container/list"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var chunkFetchBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, MaxSeqFetchBlocks*ChunkBlockSize)
		return &b
	},
}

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

type chunkFlight struct {
	done chan struct{}
	rc   int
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

	flightMu sync.Mutex
	inflight map[chunkKey]*chunkFlight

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
		inflight:  make(map[chunkKey]*chunkFlight),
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

func (c *ChunkCache) putBlocks(norm string, ver FileVersion, expectedGen uint64, startIdx int64, raw []byte) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	numBlocks := (len(raw) + ChunkBlockSize - 1) / ChunkBlockSize
	parts := make([][]byte, 0, numBlocks)
	for off := 0; off < len(raw); off += ChunkBlockSize {
		end := off + ChunkBlockSize
		if end > len(raw) {
			end = len(raw)
		}
		part := make([]byte, end-off)
		copy(part, raw[off:end])
		parts = append(parts, part)
	}
	if c.maxBytes <= 0 {
		return parts
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	fs, ok := c.files[norm]
	if !ok || fs.gen != expectedGen || fs.ver != ver {
		return parts
	}

	for i, part := range parts {
		idx := startIdx + int64(i)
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
	return parts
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

		// Singleflight deduplication: if another WinFsp worker thread is already fetching this exact block
		// from the remote server/NAS, wait for it instead of issuing a duplicate network read.
		key := chunkKey{path: norm, idx: blockIdx}
		c.flightMu.Lock()
		if existing, busy := c.inflight[key]; busy {
			c.flightMu.Unlock()
			<-existing.done
			if existing.rc != 0 {
				if total > 0 {
					break
				}
				return existing.rc
			}
			if data2, _, hit2 := c.getBlock(norm, ver, blockIdx); hit2 {
				c.hits.Add(1)
				if inBlockOff >= len(data2) {
					break
				}
				n := copy(dst[total:], data2[inBlockOff:])
				total += n
				curOff += int64(n)
				if len(data2) < ChunkBlockSize && inBlockOff+n >= len(data2) {
					break
				}
				continue
			}
			// Fall through to fetch if block was evicted or L1 cache is disabled.
			c.flightMu.Lock()
		}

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
			c.flightMu.Unlock()
			break
		}

		flight := &chunkFlight{done: make(chan struct{})}
		ownedKeys := make([]chunkKey, 0, fetchBlocks)
		for i := 0; i < fetchBlocks; i++ {
			k := chunkKey{path: norm, idx: blockIdx + int64(i)}
			if _, taken := c.inflight[k]; !taken {
				c.inflight[k] = flight
				ownedKeys = append(ownedKeys, k)
			}
		}
		c.flightMu.Unlock()

		releaseFlight := func(rc int) {
			flight.rc = rc
			c.flightMu.Lock()
			for _, k := range ownedKeys {
				if c.inflight[k] == flight {
					delete(c.inflight, k)
				}
			}
			c.flightMu.Unlock()
			close(flight.done)
		}

		c.misses.Add(1)
		bp := chunkFetchBufPool.Get().(*[]byte)
		buf := (*bp)[:fetchLen]
		n, rc := fetchFn(buf, blockOff)
		if rc != 0 {
			chunkFetchBufPool.Put(bp)
			releaseFlight(rc)
			if total > 0 {
				break
			}
			return rc
		}
		if n <= 0 {
			chunkFetchBufPool.Put(bp)
			releaseFlight(0)
			break
		}

		// Store immutable 64 KB blocks once and share read-only slices with DiskCache (zero extra copy).
		parts := c.putBlocks(norm, ver, gen, blockIdx, buf[:n])
		if c.disk != nil && c.disk.Enabled() {
			for i, part := range parts {
				c.disk.PutAsyncShared(c.driveKey, norm, ver, blockIdx+int64(i), part)
			}
		}
		releaseFlight(0)

		var copied int
		if inBlockOff < n {
			copied = copy(dst[total:], buf[inBlockOff:n])
		}
		chunkFetchBufPool.Put(bp)
		if inBlockOff >= n {
			break
		}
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

// IsSequential reports whether cursor is currently tracking a sequential read stream.
func (c *ReadCursor) IsSequential() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	ok := c.seqCount >= 2
	c.mu.Unlock()
	return ok
}

// PrefetchRange fills up to length bytes starting at offset into ChunkCache in aligned blocks
// (skipping blocks already cached or in flight via singleflight) to hide RTT during sequential streaming.
func (c *ChunkCache) PrefetchRange(relPath string, ver FileVersion, offset int64, length int, fetchFn func(buf []byte, off int64) (int, int)) {
	if !c.Enabled() || !ver.Valid || offset < 0 || length <= 0 || c.maxBytes <= 0 {
		return
	}
	if ver.Size >= 0 && offset >= ver.Size {
		return
	}
	norm := normalizeCachePath(relPath)
	startBlock := offset / ChunkBlockSize
	blockOff := startBlock * ChunkBlockSize

	if _, _, hit := c.getBlock(norm, ver, startBlock); hit {
		return
	}

	fetchLen := ((length + ChunkBlockSize - 1) / ChunkBlockSize) * ChunkBlockSize
	maxPrefetch := MaxSeqFetchBlocks * ChunkBlockSize
	if fetchLen > maxPrefetch {
		fetchLen = maxPrefetch
	}
	if ver.Size > blockOff {
		rem := ver.Size - blockOff
		if rem < int64(fetchLen) {
			fetchLen = int(rem)
		}
	}
	if fetchLen <= 0 {
		return
	}
	numBlocks := (fetchLen + ChunkBlockSize - 1) / ChunkBlockSize
	c.flightMu.Lock()
	flight := &chunkFlight{done: make(chan struct{})}
	ownedKeys := make([]chunkKey, 0, numBlocks)
	for i := 0; i < numBlocks; i++ {
		k := chunkKey{path: norm, idx: startBlock + int64(i)}
		if _, busy := c.inflight[k]; busy {
			if len(ownedKeys) == 0 {
				c.flightMu.Unlock()
				return
			}
			break
		}
		c.inflight[k] = flight
		ownedKeys = append(ownedKeys, k)
	}
	if len(ownedKeys) == 0 {
		c.flightMu.Unlock()
		return
	}
	actualFetchLen := len(ownedKeys) * ChunkBlockSize
	if actualFetchLen > fetchLen {
		actualFetchLen = fetchLen
	}
	c.flightMu.Unlock()

	release := func(rc int) {
		flight.rc = rc
		c.flightMu.Lock()
		for _, k := range ownedKeys {
			if c.inflight[k] == flight {
				delete(c.inflight, k)
			}
		}
		c.flightMu.Unlock()
		close(flight.done)
	}

	_, gen, _ := c.getBlock(norm, ver, startBlock)
	bp := chunkFetchBufPool.Get().(*[]byte)
	buf := (*bp)[:actualFetchLen]
	n, rc := fetchFn(buf, blockOff)
	if rc != 0 || n <= 0 {
		chunkFetchBufPool.Put(bp)
		release(rc)
		return
	}
	parts := c.putBlocks(norm, ver, gen, startBlock, buf[:n])
	if c.disk != nil && c.disk.Enabled() {
		for i, part := range parts {
			c.disk.PutAsyncShared(c.driveKey, norm, ver, startBlock+int64(i), part)
		}
	}
	chunkFetchBufPool.Put(bp)
	release(0)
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
	ChangeTimeNs   int64
	AllocationSize int64
	IndexNumber    uint64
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

func (m *MetaCache) pruneAttrsLocked(now time.Time) {
	for k, v := range m.attrs {
		if now.After(v.expires) {
			delete(m.attrs, k)
		}
	}
	if len(m.attrs) <= 8192 {
		return
	}
	type kv struct {
		key string
		exp time.Time
	}
	items := make([]kv, 0, len(m.attrs))
	for k, v := range m.attrs {
		items = append(items, kv{key: k, exp: v.expires})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].exp.Before(items[j].exp)
	})
	drop := len(items) - 4096
	for i := 0; i < drop; i++ {
		delete(m.attrs, items[i].key)
	}
}

func (m *MetaCache) pruneDirsLocked(now time.Time) {
	for k, v := range m.dirs {
		if now.After(v.expires) {
			delete(m.dirs, k)
		}
	}
	if len(m.dirs) <= 512 {
		return
	}
	type kv struct {
		key string
		exp time.Time
	}
	items := make([]kv, 0, len(m.dirs))
	for k, v := range m.dirs {
		items = append(items, kv{key: k, exp: v.expires})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].exp.Before(items[j].exp)
	})
	drop := len(items) - 256
	for i := 0; i < drop; i++ {
		delete(m.dirs, items[i].key)
	}
}

func (m *MetaCache) PutAttr(relPath string, attr CachedAttr) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	now := time.Now()
	m.mu.Lock()
	if len(m.attrs) > 8192 {
		m.pruneAttrsLocked(now)
	}
	m.attrs[norm] = metaAttrEntry{
		found:   true,
		attr:    attr,
		expires: now.Add(m.ttl),
	}
	m.mu.Unlock()
}

func (m *MetaCache) PutNotFound(relPath string) {
	if m == nil {
		return
	}
	norm := normalizeCachePath(relPath)
	now := time.Now()
	m.mu.Lock()
	if len(m.attrs) > 8192 {
		m.pruneAttrsLocked(now)
	}
	m.attrs[norm] = metaAttrEntry{
		found:   false,
		expires: now.Add(m.negTTL),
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
	now := time.Now()
	exp := now.Add(m.ttl)
	cp := make([]CachedAttr, len(entries))
	copy(cp, entries)

	m.mu.Lock()
	if len(m.dirs) > 512 {
		m.pruneDirsLocked(now)
	}
	if len(m.attrs) > 8192 {
		m.pruneAttrsLocked(now)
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
