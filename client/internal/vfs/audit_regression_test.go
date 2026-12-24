//go:build windows

package vfs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"landrive/client/internal/config"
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
		"/conversations/7000b430-212c-4f14-95ef-a952145f3c05.db-wal",
		"/conversations/7000b430-212c-4f14-95ef-a952145f3c05.db-shm",
		"/conversations/7000b430-212c-4f14-95ef-a952145f3c05.db-journal",
		"/dir/state.vscdb-wal",
		"/dir/app.sqlite-shm",
		"/dir/data.wal",
		"/dir/data.shm",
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

func TestBuildNetworkVolumePrefixUsesVirtualHost(t *testing.T) {
	drv1 := &config.DriveConfig{
		ID:       "drv-1",
		Name:     "绿联NAS",
		Protocol: config.ProtoSMB,
		Host:     "192.168.5.173",
	}
	p1 := buildNetworkVolumePrefix(drv1, "Y:", nil)
	if p1 != `\landrive\绿联NAS` {
		t.Fatalf("expected virtual prefix \\landrive\\绿联NAS, got %q", p1)
	}
	if strings.Contains(p1, "192.168") {
		t.Fatalf("volumePrefix must not embed raw LAN IP: %q", p1)
	}

	// Duplicate share name across two connected drives must disambiguate with drive letter.
	drv2 := &config.DriveConfig{
		ID:       "drv-2",
		Name:     "绿联NAS",
		Protocol: config.ProtoLanDrive,
		Host:     "172.16.29.146",
	}
	existing := map[string]*mountedEntry{
		"drv-1": {connected: true, volumePrefix: p1},
	}
	p2 := buildNetworkVolumePrefix(drv2, "Z:", existing)
	if p2 != `\landrive\绿联NAS-Z` {
		t.Fatalf("expected disambiguated prefix \\landrive\\绿联NAS-Z, got %q", p2)
	}
}

func TestWatchdogFailureThresholdPreventsMUPFalseRemount(t *testing.T) {
	// Single-tick MUP timeout while drive still exists must NOT trigger immediate teardown.
	if got := watchdogFailureThreshold(driveAccessTimeout, true, false); got != 2 {
		t.Fatalf("expected threshold=2 for driveAccessTimeout, got %d", got)
	}
	// Transient error while drive letter still registered requires 2 ticks.
	if got := watchdogFailureThreshold(driveAccessUnavailable, true, false); got != 2 {
		t.Fatalf("expected threshold=2 for unavailable-but-registered drive, got %d", got)
	}
	// Genuinely vanished drive letter must trigger immediately.
	if got := watchdogFailureThreshold(driveAccessUnavailable, false, false); got != 1 {
		t.Fatalf("expected threshold=1 for vanished drive, got %d", got)
	}
	// Reconnecting session gets 3 ticks grace.
	if got := watchdogFailureThreshold(driveAccessOK, true, true); got != 3 {
		t.Fatalf("expected threshold=3 for reconnecting session, got %d", got)
	}
}

func TestMountPoints2SubKeyFormatting(t *testing.T) {
	if got := mountPoints2SubKey(`\landrive\绿联NAS`); got != "##landrive#绿联NAS" {
		t.Fatalf("unexpected MountPoints2 subkey: %q", got)
	}
	if got := mountPoints2SubKey(`\\landrive\一卷文件中转站\`); got != "##landrive#一卷文件中转站" {
		t.Fatalf("unexpected MountPoints2 subkey: %q", got)
	}
	if got := mountPoints2SubKey(""); got != "" {
		t.Fatalf("expected empty subkey for empty prefix, got %q", got)
	}
}

func TestSyncDLLFileIdempotentAndReplace(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.dll")
	dst := filepath.Join(dir, "dst.dll")

	if err := os.WriteFile(src, []byte("winfsp-v1-payload"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := syncDLLFile(src, dst); err != nil {
		t.Fatalf("initial syncDLLFile failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "winfsp-v1-payload" {
		t.Fatalf("unexpected dst content: %q err=%v", string(got), err)
	}
	// Second sync with identical content should be an idempotent no-op.
	if err := syncDLLFile(src, dst); err != nil {
		t.Fatalf("idempotent syncDLLFile failed: %v", err)
	}
	// Update src and verify dst is replaced cleanly.
	if err := os.WriteFile(src, []byte("winfsp-v2-updated"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := syncDLLFile(src, dst); err != nil {
		t.Fatalf("replace syncDLLFile failed: %v", err)
	}
	got2, err := os.ReadFile(dst)
	if err != nil || string(got2) != "winfsp-v2-updated" {
		t.Fatalf("unexpected updated dst content: %q err=%v", string(got2), err)
	}
}
func TestBuildMountTargetMountManagerSelection(t *testing.T) {
	if target, mm := buildMountTarget("D:", "", true); target != `\\.\D:` || !mm {
		t.Fatalf("expected elevated local mount to use \\\\.\\D: (mm=true), got %q mm=%v", target, mm)
	}
	if target, mm := buildMountTarget("D:", "", false); target != "D:" || mm {
		t.Fatalf("expected non-elevated local mount to use D: (mm=false), got %q mm=%v", target, mm)
	}
	if target, mm := buildMountTarget("Z:", `\landrive\NAS`, true); target != "Z:" || mm {
		t.Fatalf("expected elevated network mount to stay Z: (mm=false), got %q mm=%v", target, mm)
	}
	if target, mm := buildMountTarget("Z:", `\landrive\NAS`, false); target != "Z:" || mm {
		t.Fatalf("expected non-elevated network mount to stay Z: (mm=false), got %q mm=%v", target, mm)
	}
}

func TestBuildWinFspMountOptsUsesExactNTFS(t *testing.T) {
	opts, safeVol := buildWinFspMountOpts("loffee,Laptop", `\landrive\NAS`, 1500, false)
	if safeVol != "loffee Laptop" {
		t.Fatalf("expected sanitized volname 'loffee Laptop', got %q", safeVol)
	}
	joined := strings.Join(opts, " ")
	if !strings.Contains(joined, "--ExactFileSystemName=NTFS") {
		t.Fatalf("expected --ExactFileSystemName=NTFS in mountOpts, got: %s", joined)
	}
	if !strings.Contains(joined, "--FileSecurity=D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;AU)") {
		t.Fatalf("expected writable --FileSecurity SDDL in mountOpts, got: %s", joined)
	}
	if strings.Contains(joined, "fsname=LanDrive") {
		t.Fatalf("legacy fsname=LanDrive should be removed, got: %s", joined)
	}
	if !strings.Contains(joined, `--VolumePrefix=\landrive\NAS`) {
		t.Fatalf("expected --VolumePrefix preserved, got: %s", joined)
	}

	roOpts, _ := buildWinFspMountOpts("ReadOnlyDrive", "", 1500, true)
	roJoined := strings.Join(roOpts, " ")
	if !strings.Contains(roJoined, "--FileSecurity=D:P(A;;FRFX;;;SY)(A;;FRFX;;;BA)(A;;FRFX;;;AU)") {
		t.Fatalf("expected read-only --FileSecurity SDDL in mountOpts, got: %s", roJoined)
	}
}