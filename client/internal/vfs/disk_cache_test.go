package vfs

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskCacheLRUEvictionAndClear(t *testing.T) {
	dir := t.TempDir()
	dc := NewDiskCache(dir, 1) // 1 MB limit
	defer dc.Close()

	ver := FileVersion{MtimeNs: 123456, Size: 2 * 1024 * 1024, Valid: true}
	chunk := bytes.Repeat([]byte("A"), 200*1024) // 200 KB each

	// Write 5 chunks (1000 KB, fits under 1 MB).
	for i := int64(0); i < 5; i++ {
		if ok := dc.processWriteJob(diskWriteJob{
			gen:    dc.clearGen.Load(),
			bucket: "aa",
			name:   string(rune('a'+i)) + ".blk",
			data:   chunk,
		}); ok {
			t.Fatalf("unexpected evict trigger at chunk %d", i)
		}
	}

	// Manually seed matching key via PutAsyncShared -> drain, or verify directly through processWriteJob + Get LRU ordering.
	// Touch chunk 0 to make it MRU.
	rel0 := filepath.Join("aa", "a.blk")
	dc.mu.Lock()
	if elem, ok := dc.entries[rel0]; ok {
		dc.lru.MoveToFront(elem)
	}
	dc.mu.Unlock()

	// Write chunk 5 (total 1200 KB > 1024 KB) -> triggers eviction down to ~870 KB (removes 2 oldest: chunks 1 and 2).
	if needEvict := dc.processWriteJob(diskWriteJob{
		gen:    dc.clearGen.Load(),
		bucket: "aa",
		name:   "f.blk",
		data:   chunk,
	}); !needEvict {
		t.Fatal("expected evict trigger at chunk 5")
	}
	dc.evictIfNeeded()

	// Chunk 0 (moved to front) must survive; chunk 1 (LRU) must be evicted.
	if _, err := os.Stat(filepath.Join(dir, "aa", "a.blk")); err != nil {
		t.Fatalf("expected MRU chunk a.blk to survive eviction, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aa", "b.blk")); !os.IsNotExist(err) {
		t.Fatalf("expected LRU chunk b.blk to be evicted, got err=%v", err)
	}

	// Test Clear resets LRU and entries.
	dc.Clear()
	st := dc.Stats()
	if st.FileCount != 0 || st.UsedBytes != 0 {
		t.Fatalf("expected empty cache after Clear, got %+v", st)
	}

	// Test Get/SetMaxMB smoke.
	dc.SetMaxMB(2)
	dc.PutAsync("drv", "/file.bin", ver, 0, []byte("hello-disk-cache"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if data, ok := dc.Get("drv", "/file.bin", ver, 0); ok {
			if string(data) != "hello-disk-cache" {
				t.Fatalf("unexpected cached payload: %q", string(data))
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for async DiskCache write")
}
