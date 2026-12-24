package vfs

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultDiskCacheMB = 1024  // 1 GB default persistent local SSD read cache
	MaxDiskCacheMB     = 20480 // 20 GB max configurable SSD cache
)

// DiskCacheStats reports persistent SSD L2 cache usage and hit/miss metrics.
type DiskCacheStats struct {
	Dir       string `json:"dir"`
	Enabled   bool   `json:"enabled"`
	UsedBytes int64  `json:"used_bytes"`
	MaxBytes  int64  `json:"max_bytes"`
	FileCount int    `json:"file_count"`
	HitCount  uint64 `json:"hit_count"`
	MissCount uint64 `json:"miss_count"`
}

type diskWriteJob struct {
	gen      uint64
	bucket   string
	name     string
	data     []byte
}

type diskEntryMeta struct {
	relPath string
	size    int64
	modTime time.Time
}

// DiskCache implements a crash-safe, version-addressed persistent L2 SSD chunk cache.
// Every block filename incorporates sha256(driveKey|path|mtimeNs|size), making stale reads
// across restarts or remote edits cryptographically impossible.
type DiskCache struct {
	dir string

	maxBytes atomic.Int64
	clearGen atomic.Uint64
	hits     atomic.Uint64
	misses   atomic.Uint64

	mu        sync.Mutex
	writeMu   sync.Mutex
	evictMu   sync.Mutex
	usedBytes int64
	lru       *list.List               // front = MRU, back = LRU
	entries   map[string]*list.Element // relPath -> *list.Element(*diskEntryMeta)

	writeCh   chan diskWriteJob
	touchCh   chan string
	stopCh    chan struct{}
	closeOnce sync.Once
	stopWg    sync.WaitGroup
}

func DefaultDiskCacheDir() string {
	if custom := os.Getenv("LANDRIVE_DATA_DIR"); custom != "" {
		return filepath.Join(custom, "Cache")
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "LanDrive", "Cache")
}

func NewDiskCache(dir string, maxMB int) *DiskCache {
	if dir == "" {
		dir = DefaultDiskCacheDir()
	}
	if maxMB < 0 {
		maxMB = 0
	}
	if maxMB > MaxDiskCacheMB {
		maxMB = MaxDiskCacheMB
	}
	d := &DiskCache{
		dir:     dir,
		lru:     list.New(),
		entries: make(map[string]*list.Element),
		writeCh: make(chan diskWriteJob, 512),
		touchCh: make(chan string, 128),
		stopCh:  make(chan struct{}),
	}
	d.maxBytes.Store(int64(maxMB) * 1024 * 1024)
	if maxMB > 0 {
		_ = os.MkdirAll(dir, 0700)
	}
	d.stopWg.Add(1)
	go d.worker()
	go d.scanExisting()
	return d
}

func (d *DiskCache) Enabled() bool {
	return d != nil && d.maxBytes.Load() > 0
}

func (d *DiskCache) SetMaxMB(maxMB int) {
	if d == nil {
		return
	}
	if maxMB < 0 {
		maxMB = 0
	}
	if maxMB > MaxDiskCacheMB {
		maxMB = MaxDiskCacheMB
	}
	d.maxBytes.Store(int64(maxMB) * 1024 * 1024)
	if maxMB > 0 {
		_ = os.MkdirAll(d.dir, 0700)
		d.evictIfNeeded()
	}
}

func (d *DiskCache) Close() {
	if d == nil {
		return
	}
	d.closeOnce.Do(func() {
		close(d.stopCh)
	})
	d.stopWg.Wait()
}

func diskFileHash(driveKey, normPath string, ver FileVersion) string {
	raw := fmt.Sprintf("%s|%s|%d|%d", driveKey, normPath, ver.MtimeNs, ver.Size)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16]) // 32 hex chars
}

func (d *DiskCache) blockRelPath(driveKey, normPath string, ver FileVersion, blockIdx int64) (bucket, name, rel string) {
	h := diskFileHash(driveKey, normPath, ver)
	bucket = h[:2]
	name = fmt.Sprintf("%s_%d.blk", h, blockIdx)
	rel = filepath.Join(bucket, name)
	return bucket, name, rel
}

// Get reads a cached 64KB block from local SSD if present for the exact (driveKey, path, mtimeNs, size, blockIdx).
func (d *DiskCache) Get(driveKey, normPath string, ver FileVersion, blockIdx int64) ([]byte, bool) {
	if !d.Enabled() || !ver.Valid {
		return nil, false
	}
	gen := d.clearGen.Load()
	_, _, rel := d.blockRelPath(driveKey, normPath, ver, blockIdx)
	full := filepath.Join(d.dir, rel)
	data, err := os.ReadFile(full)
	if err != nil {
		d.misses.Add(1)
		return nil, false
	}
	d.hits.Add(1)
	now := time.Now()
	d.mu.Lock()
	if d.clearGen.Load() == gen {
		if elem, ok := d.entries[rel]; ok {
			e := elem.Value.(*diskEntryMeta)
			d.lru.MoveToFront(elem)
			if now.Sub(e.modTime) > 2*time.Minute {
				e.modTime = now
				select {
				case d.touchCh <- full:
				default:
				}
			}
		} else {
			meta := &diskEntryMeta{relPath: rel, size: int64(len(data)), modTime: now}
			d.entries[rel] = d.lru.PushFront(meta)
			d.usedBytes += meta.size
		}
	}
	d.mu.Unlock()
	return data, true
}

// PutAsync enqueues a 64KB block for non-blocking background persistence to SSD, copying data defensively.
func (d *DiskCache) PutAsync(driveKey, normPath string, ver FileVersion, blockIdx int64, data []byte) {
	if !d.Enabled() || !ver.Valid || len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	d.PutAsyncShared(driveKey, normPath, ver, blockIdx, cp)
}

// PutAsyncShared enqueues an immutable read-only 64KB block slice without an extra memory copy.
func (d *DiskCache) PutAsyncShared(driveKey, normPath string, ver FileVersion, blockIdx int64, immutableData []byte) {
	if !d.Enabled() || !ver.Valid || len(immutableData) == 0 {
		return
	}
	bucket, name, _ := d.blockRelPath(driveKey, normPath, ver, blockIdx)
	job := diskWriteJob{
		gen:    d.clearGen.Load(),
		bucket: bucket,
		name:   name,
		data:   immutableData,
	}
	select {
	case d.writeCh <- job:
	default:
		// Drop write job under extreme backpressure; never stall FUSE Read path.
	}
}

// Clear removes all cached files from the local SSD cache directory.
func (d *DiskCache) Clear() {
	if d == nil {
		return
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	d.clearGen.Add(1)
	if entries, err := os.ReadDir(d.dir); err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(d.dir, e.Name()))
		}
	}
	d.clearGen.Add(1)
	d.mu.Lock()
	d.lru.Init()
	d.entries = make(map[string]*list.Element)
	d.usedBytes = 0
	d.mu.Unlock()
}

func (d *DiskCache) Stats() DiskCacheStats {
	if d == nil {
		return DiskCacheStats{}
	}
	d.mu.Lock()
	st := DiskCacheStats{
		Dir:       d.dir,
		Enabled:   d.maxBytes.Load() > 0,
		UsedBytes: d.usedBytes,
		MaxBytes:  d.maxBytes.Load(),
		FileCount: len(d.entries),
		HitCount:  d.hits.Load(),
		MissCount: d.misses.Load(),
	}
	d.mu.Unlock()
	return st
}

func (d *DiskCache) scanExisting() {
	if d == nil {
		return
	}
	startGen := d.clearGen.Load()
	found := make(map[string]diskEntryMeta)
	var total int64
	_ = filepath.WalkDir(d.dir, func(p string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		if filepath.Ext(entry.Name()) != ".blk" {
			// Clean up leftover .tmp files from previous abrupt shutdowns
			if filepath.Ext(entry.Name()) == ".tmp" {
				_ = os.Remove(p)
			}
			return nil
		}
		info, iErr := entry.Info()
		if iErr != nil {
			return nil
		}
		rel, rErr := filepath.Rel(d.dir, p)
		if rErr != nil {
			return nil
		}
		found[rel] = diskEntryMeta{
			relPath: rel,
			size:    info.Size(),
			modTime: info.ModTime(),
		}
		total += info.Size()
		return nil
	})

	// Sort ascending (oldest first) so pushing undiscovered entries to the back in reverse order
	// keeps lru.Back() as strictly the oldest entry without displacing hot runtime entries.
	sorted := make([]diskEntryMeta, 0, len(found))
	for _, v := range found {
		sorted = append(sorted, v)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].modTime.Before(sorted[j].modTime)
	})

	d.mu.Lock()
	if d.clearGen.Load() != startGen {
		d.mu.Unlock()
		return
	}
	for i := len(sorted) - 1; i >= 0; i-- {
		v := sorted[i]
		if _, exists := d.entries[v.relPath]; !exists {
			cp := v
			d.entries[v.relPath] = d.lru.PushBack(&cp)
			d.usedBytes += cp.size
		}
	}
	d.mu.Unlock()
	d.evictIfNeeded()
}

func (d *DiskCache) worker() {
	defer d.stopWg.Done()
	for {
		select {
		case <-d.stopCh:
			return
		case job := <-d.writeCh:
			needEvict := d.processWriteJob(job)
			if needEvict {
				d.evictIfNeeded()
			}
		case touchPath := <-d.touchCh:
			now := time.Now()
			_ = os.Chtimes(touchPath, now, now)
		}
	}
}

func (d *DiskCache) processWriteJob(job diskWriteJob) bool {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if job.gen != d.clearGen.Load() || !d.Enabled() {
		return false
	}
	bDir := filepath.Join(d.dir, job.bucket)
	if err := os.MkdirAll(bDir, 0700); err != nil {
		return false
	}
	finalPath := filepath.Join(bDir, job.name)
	tmpPath := finalPath + ".tmp"
	if err := os.WriteFile(tmpPath, job.data, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return false
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return false
	}
	rel := filepath.Join(job.bucket, job.name)
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if job.gen != d.clearGen.Load() {
		return false
	}
	if elem, exists := d.entries[rel]; exists {
		old := elem.Value.(*diskEntryMeta)
		d.usedBytes -= old.size
		old.size = int64(len(job.data))
		old.modTime = now
		d.usedBytes += old.size
		d.lru.MoveToFront(elem)
	} else {
		meta := &diskEntryMeta{
			relPath: rel,
			size:    int64(len(job.data)),
			modTime: now,
		}
		d.entries[rel] = d.lru.PushFront(meta)
		d.usedBytes += meta.size
	}
	return d.usedBytes > d.maxBytes.Load()
}

func (d *DiskCache) evictIfNeeded() {
	limit := d.maxBytes.Load()
	if limit <= 0 {
		return
	}
	d.evictMu.Lock()
	defer d.evictMu.Unlock()

	target := (limit * 85) / 100 // Evict down to 85% low-watermark in a single O(1)-per-entry batch

	var toRemove []string
	d.mu.Lock()
	if d.usedBytes <= limit {
		d.mu.Unlock()
		return
	}
	for d.usedBytes > target {
		back := d.lru.Back()
		if back == nil {
			break
		}
		d.lru.Remove(back)
		meta := back.Value.(*diskEntryMeta)
		delete(d.entries, meta.relPath)
		d.usedBytes -= meta.size
		if d.usedBytes < 0 {
			d.usedBytes = 0
		}
		toRemove = append(toRemove, meta.relPath)
	}
	d.mu.Unlock()

	for _, rel := range toRemove {
		_ = os.Remove(filepath.Join(d.dir, rel))
	}
}
