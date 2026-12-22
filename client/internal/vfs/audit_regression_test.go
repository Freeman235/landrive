//go:build windows

package vfs

import (
	"bytes"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsSyncOnlyFileNameRFPartAndTemp(t *testing.T) {
	syncOnly := []string{
		"/dir/download.!ut",
		"/dir/movie.mp4.downloading",
		"/dir/~$report.docx",
		"/dir/notes.txt~",
		"/dir/.doc.swp",
		"/dir/save.tmp",
		"/dir/Desktop.ini",
	}
	for _, p := range syncOnly {
		if !IsSyncOnlyFileName(p) {
			t.Errorf("expected IsSyncOnlyFileName(%q) == true, got false", p)
		}
	}

	// Normal files and .rfpart/.filepart stay eligible for SSD staging (large files use RenamePending,
	// while small <=256 KB files are serialized against Rename/Unlink by stageCommitTracker).
	stageable := []string{
		"/LanDrive服务端使用说明书.docx",
		"/.LanDrive服务端使用说明书.docx.18588-1797915652790-17.rfpart",
		"/dir/archive.zip.filepart",
		"/LanDrive-Client-Setup.exe",
		"/photos/IMG_0001.jpg",
		"/report.pdf",
	}
	for _, p := range stageable {
		if IsSyncOnlyFileName(p) {
			t.Errorf("expected IsSyncOnlyFileName(%q) == false, got true", p)
		}
	}
}

func TestStageCommitTrackerSerializesRename(t *testing.T) {
	var tracker stageCommitTracker
	var uploaded atomic.Bool

	finish := tracker.Begin("/docs/.manual.docx.12345.rfpart")
	go func() {
		time.Sleep(60 * time.Millisecond)
		uploaded.Store(true)
		finish()
	}()

	// Exact-path WaitPrefix must block until small-file commit finishes.
	tracker.WaitPrefix("/docs/.manual.docx.12345.rfpart")
	if !uploaded.Load() {
		t.Fatal("WaitPrefix returned before in-flight commit finished")
	}

	// Directory-prefix WaitPrefix must also wait for child file commits.
	uploaded.Store(false)
	finish2 := tracker.Begin("/docs/sub/small.docx")
	go func() {
		time.Sleep(50 * time.Millisecond)
		uploaded.Store(true)
		finish2()
	}()

	tracker.WaitPrefix("/docs")
	if !uploaded.Load() {
		t.Fatal("parent dir WaitPrefix returned before child commit finished")
	}
}

func TestChunkCacheSingleflightAndZeroDataCorruption(t *testing.T) {
	dir := t.TempDir()
	disk := NewDiskCache(dir, 16)
	defer disk.Close()

	cc := NewChunkCacheWithDisk("drv1", 16, 64, disk)
	payload := bytes.Repeat([]byte("LanDriveSingleFlightTestData1234"), ChunkBlockSize/32)
	ver := FileVersion{MtimeNs: 123456789, Size: int64(len(payload)), Valid: true}

	var fetchCalls atomic.Int32
	fetchFn := func(buf []byte, off int64) (int, int) {
		fetchCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		n := copy(buf, payload[off:])
		return n, 0
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := make([]byte, ChunkBlockSize)
			n := cc.Read("/test.bin", ver, dst, 0, nil, fetchFn)
			if n != ChunkBlockSize {
				errs <- fmt.Errorf("short read: %d", n)
				return
			}
			if !bytes.Equal(dst, payload) {
				errs <- fmt.Errorf("payload mismatch")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("expected 1 singleflight remote fetch across %d concurrent readers, got %d", workers, got)
	}

	// Idempotent Close check
	disk.Close()
	disk.Close()
}

func TestMetaCacheSoftEvictionKeepsFreshEntries(t *testing.T) {
	mc := NewMetaCache(5000)
	// Insert 6000 already-expired entries and 3000 fresh entries.
	mc.mu.Lock()
	past := time.Now().Add(-10 * time.Second)
	future := time.Now().Add(10 * time.Second)
	for i := 0; i < 6000; i++ {
		mc.attrs[fmt.Sprintf("/expired/%d", i)] = metaAttrEntry{
			found:   true,
			attr:    CachedAttr{Name: fmt.Sprintf("%d", i)},
			expires: past,
		}
	}
	for i := 0; i < 3000; i++ {
		mc.attrs[fmt.Sprintf("/fresh/%d", i)] = metaAttrEntry{
			found:   true,
			attr:    CachedAttr{Name: fmt.Sprintf("%d", i)},
			expires: future,
		}
	}
	mc.mu.Unlock()

	// Trigger prune via PutAttr (total was 9000 > 8192).
	mc.PutAttr("/fresh/new", CachedAttr{Name: "new"})

	// Fresh entries must survive because expired entries are purged first!
	if _, found, hit := mc.GetAttr("/fresh/0"); !hit || !found {
		t.Fatal("fresh MetaCache entry was unexpectedly wiped during prune")
	}
	if _, found, hit := mc.GetAttr("/fresh/2999"); !hit || !found {
		t.Fatal("fresh MetaCache entry 2999 was unexpectedly wiped during prune")
	}
	if _, _, hit := mc.GetAttr("/expired/0"); hit {
		t.Fatal("expired entry should have been pruned")
	}
}
