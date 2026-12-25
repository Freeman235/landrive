//go:build windows

package vfs

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/winfspnative"
)

func TestSMBNativeInterfaceAssertions(t *testing.T) {
	var _ winfspnative.NativeFS = (*SMBNativeFS)(nil)
	var _ MountBackend = (*SMBNativeFS)(nil)
}

func TestBuildExtendedUNCPathAndTraversalGuard(t *testing.T) {
	got, ok := buildExtendedUNCPath("192.168.5.10", "128G SSD", "Work/2026", "sub/CaseTest.txt")
	if !ok || got != `\\?\UNC\192.168.5.10\128G SSD\Work\2026\sub\CaseTest.txt` {
		t.Fatalf("buildExtendedUNCPath = (%q, %v)", got, ok)
	}
	rootGot, ok := buildExtendedUNCPath("192.168.5.10", "Share", "", "/")
	if !ok || rootGot != `\\?\UNC\192.168.5.10\Share` {
		t.Fatalf("root UNC mismatch: (%q, %v)", rootGot, ok)
	}
	blocked := []string{
		"../secret.txt",
		"a/../../Windows",
		"file.txt:ads",
		"bad\x00name",
	}
	for _, rel := range blocked {
		if _, ok := buildExtendedUNCPath("192.168.5.10", "Share", "", rel); ok {
			t.Errorf("expected traversal/injection %q to be rejected", rel)
		}
	}
}

func TestFormatUNCUsernameAndNTSTATUSMappings(t *testing.T) {
	if got := formatUNCUsername("MYDOM", "alice"); got != `MYDOM\alice` {
		t.Fatalf("formatUNCUsername = %q", got)
	}
	if got := formatUNCUsername("MYDOM", `OTHER\bob`); got != `OTHER\bob` {
		t.Fatalf("formatUNCUsername domain override = %q", got)
	}
	if got := formatUNCUsername("MYDOM", "alice@example.com"); got != "alice@example.com" {
		t.Fatalf("formatUNCUsername UPN = %q", got)
	}

	if st := mapWin32ToNTSTATUS(windows.ERROR_FILE_EXISTS); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("ERROR_FILE_EXISTS -> 0x%X", st)
	}
	if st := mapWin32ToNTSTATUS(windows.ERROR_DIR_NOT_EMPTY); st != winfspnative.StatusDirectoryNotEmpty {
		t.Fatalf("ERROR_DIR_NOT_EMPTY -> 0x%X", st)
	}
	if st := mapWin32ToNTSTATUS(errBadNetPath); st != winfspnative.StatusNetworkUnreachable {
		t.Fatalf("ERROR_BAD_NETPATH -> 0x%X", st)
	}
	if st := mapWin32ToNTSTATUS(errSemTimeout); st != winfspnative.StatusIoTimeout {
		t.Fatalf("ERROR_SEM_TIMEOUT -> 0x%X", st)
	}
	if st := mapOSFileErrToNTSTATUS(os.ErrExist); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("os.ErrExist -> 0x%X", st)
	}
	if st := fuseErrToNTSTATUS(-17); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("EEXIST -> 0x%X", st)
	}
}

func TestSMBNativeVirtualRootAliasCollisionAndOfflineBreaker(t *testing.T) {
	se := &smbUncShareEntry{
		alias:     "128G SSD",
		shareName: "128G SSD",
		uncRoot:   `\\192.168.5.99\128G SSD`,
		extRoot:   `\\?\UNC\192.168.5.99\128G SSD`,
	}
	unc := &smbUncBackend{
		driveID:     "smb-test",
		host:        "192.168.5.99",
		port:        445,
		offlineFlag: getHostOfflineFlag("192.168.5.99"),
		shares:      []*smbUncShareEntry{se},
		byAliasLow:  map[string]*smbUncShareEntry{"128g ssd": se},
	}
	unc.offlineFlag.Store(false)
	fs := &SMBNativeFS{unc: unc}
	if !fs.UsesNativeUNC() {
		t.Fatal("expected UsesNativeUNC() == true")
	}

	// Alias lookup is case-insensitive and preserves real casing.
	vRootCtx := &smbUncHandle{relPath: "/", isDir: true, isVRoot: true}
	de, st := fs.GetDirInfoByName(vRootCtx, "128g ssd")
	if st != winfspnative.StatusSuccess || de.Name != "128G SSD" {
		t.Fatalf("GetDirInfoByName alias = (%+v, 0x%X)", de, st)
	}

	// Create on virtual root or alias root must return StatusObjectNameCollision.
	var ofi winfspnative.OpenFileInfo
	if _, st := fs.Create(`\`, 0, 0, 0, 0, &ofi); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("Create on vroot = 0x%X, want StatusObjectNameCollision", st)
	}
	if _, st := fs.Create(`\128g ssd`, 0, 0, 0, 0, &ofi); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("Create on alias root = 0x%X, want StatusObjectNameCollision", st)
	}

	// CanDelete on virtual root / alias root must return StatusAccessDenied.
	if st := fs.CanDelete(vRootCtx, `\`); st != winfspnative.StatusAccessDenied {
		t.Fatalf("CanDelete vroot = 0x%X, want StatusAccessDenied", st)
	}
	entryCtx := &smbUncHandle{relPath: "/128G SSD", isDir: true, isEntryRoot: true}
	if st := fs.CanDelete(entryCtx, `\128G SSD`); st != winfspnative.StatusAccessDenied {
		t.Fatalf("CanDelete entry root = 0x%X, want StatusAccessDenied", st)
	}

	// Offline circuit breaker must fail fast without touching Win32 CreateFileW.
	setSMBUncHostOffline("192.168.5.99", true)
	defer setSMBUncHostOffline("192.168.5.99", false)
	if _, st := fs.Open(`\128G SSD\file.txt`, 0, windows.GENERIC_READ, &ofi); st != winfspnative.StatusNetworkUnreachable {
		t.Fatalf("offline Open = 0x%X, want StatusNetworkUnreachable", st)
	}
	if st := fs.GetSecurityByName(`\128G SSD\file.txt`, nil, 0, 0); st != winfspnative.StatusNetworkUnreachable {
		t.Fatalf("offline GetSecurityByName = 0x%X, want StatusNetworkUnreachable", st)
	}
}

func TestSMBNativeFallbackCanDeleteNonEmptyPending(t *testing.T) {
	um := upload.NewManager()
	defer um.CancelAllForDrive("drv-smb-fb")

	dir := t.TempDir()
	stageFile := filepath.Join(dir, "pending.stage")
	if err := os.WriteFile(stageFile, bytes.Repeat([]byte("X"), 300*1024), 0644); err != nil {
		t.Fatal(err)
	}

	blockCh := make(chan struct{})
	defer close(blockCh)
	_, err := um.EnqueueStagedUpload(upload.StagedUploadReq{
		DriveID:     "drv-smb-fb",
		DriveLetter: "Y:",
		RelPath:     "/128G SSD/nonempty/file.bin",
		StagePath:   stageFile,
		TotalBytes:  300 * 1024,
		ModTime:     time.Now(),
		UploadFn: func(_ context.Context, _, _ string, _ func(int64)) error {
			<-blockCh
			return nil
		},
	})
	if err != nil {
		t.Fatalf("EnqueueStagedUpload failed: %v", err)
	}

	ms := &smbMountedShare{alias: "128G SSD", shareName: "128G SSD"}
	leg := &SMBUnionFS{
		driveID:    "drv-smb-fb",
		uploader:   um,
		shares:     []*smbMountedShare{ms},
		byAliasLow: map[string]*smbMountedShare{"128g ssd": ms},
	}
	fs := &SMBNativeFS{legacy: leg}
	dirCtx := &smbNativeHandle{relPath: "/128G SSD/nonempty", isDir: true, lazy: true}
	if st := fs.CanDelete(dirCtx, `\128G SSD\nonempty`); st != winfspnative.StatusDirectoryNotEmpty {
		t.Fatalf("CanDelete non-empty pending dir = 0x%X, want StatusDirectoryNotEmpty", st)
	}
	if st := fs.SetDelete(dirCtx, `\128G SSD\nonempty`, true); st != winfspnative.StatusDirectoryNotEmpty {
		t.Fatalf("SetDelete non-empty pending dir = 0x%X, want StatusDirectoryNotEmpty", st)
	}
}

func TestSMBFallbackEnvSwitches(t *testing.T) {
	t.Setenv("LANDRIVE_LEGACY_FUSE", "")
	t.Setenv("LANDRIVE_LEGACY_SMB_FUSE", "")
	t.Setenv("LANDRIVE_SMB_FORCE_GOSMB2", "")
	t.Setenv("LANDRIVE_SMB_FORCE_UNC", "")

	// 1. Default (no env, UseNativeUNC: false) -> go-smb2
	cfgOff := &config.DriveConfig{UseNativeUNC: false}
	if useLegacyFuseForSMB() || shouldUseSMBNativeUNC(cfgOff) {
		t.Fatal("expected WinFsp Native + go-smb2 by default")
	}

	// 2. Per-drive opt-in (no env, UseNativeUNC: true) -> Native UNC
	cfgOn := &config.DriveConfig{UseNativeUNC: true}
	if !shouldUseSMBNativeUNC(cfgOn) {
		t.Fatal("expected UseNativeUNC=true to enable Native UNC")
	}

	// 3. UseNativeUNC: true + LANDRIVE_SMB_FORCE_GOSMB2=1 -> force go-smb2
	t.Setenv("LANDRIVE_SMB_FORCE_GOSMB2", "1")
	if shouldUseSMBNativeUNC(cfgOn) {
		t.Fatal("expected LANDRIVE_SMB_FORCE_GOSMB2=1 to override UseNativeUNC=true")
	}
	t.Setenv("LANDRIVE_SMB_FORCE_GOSMB2", "")

	// 4. UseNativeUNC: false + LANDRIVE_SMB_FORCE_UNC=1 -> force Native UNC
	t.Setenv("LANDRIVE_SMB_FORCE_UNC", "1")
	if !shouldUseSMBNativeUNC(cfgOff) {
		t.Fatal("expected LANDRIVE_SMB_FORCE_UNC=1 to enable Native UNC")
	}
	t.Setenv("LANDRIVE_SMB_FORCE_UNC", "")

	// 5. Legacy cgofuse fallback switches
	t.Setenv("LANDRIVE_LEGACY_FUSE", "1")
	if !useLegacyFuseForSMB() {
		t.Fatal("expected LANDRIVE_LEGACY_FUSE=1 to fall back SMB to cgofuse")
	}
	t.Setenv("LANDRIVE_LEGACY_FUSE", "")

	t.Setenv("LANDRIVE_LEGACY_SMB_FUSE", "1")
	if !useLegacyFuseForSMB() {
		t.Fatal("expected LANDRIVE_LEGACY_SMB_FUSE=1 to fall back SMB to cgofuse")
	}
}

func TestUploadCancelByPathDirectoryPrefixWaitsRunning(t *testing.T) {
	um := upload.NewManager()
	defer um.CancelAllForDrive("drv-cancel-wait")

	dir := t.TempDir()
	stageFile := filepath.Join(dir, "running.stage")
	if err := os.WriteFile(stageFile, bytes.Repeat([]byte("Z"), 300*1024), 0644); err != nil {
		t.Fatal(err)
	}

	startedCh := make(chan struct{})
	releasedCh := make(chan struct{})
	_, err := um.EnqueueStagedUpload(upload.StagedUploadReq{
		DriveID:     "drv-cancel-wait",
		DriveLetter: "Y:",
		RelPath:     "/128G SSD/tempdir/big.bin",
		StagePath:   stageFile,
		TotalBytes:  300 * 1024,
		ModTime:     time.Now(),
		UploadFn: func(ctx context.Context, _, _ string, _ func(int64)) error {
			close(startedCh)
			<-ctx.Done()
			time.Sleep(120 * time.Millisecond)
			close(releasedCh)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("EnqueueStagedUpload failed: %v", err)
	}

	select {
	case <-startedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("upload task did not start in time")
	}

	if !um.CancelByPath("drv-cancel-wait", "/128G SSD/tempdir") {
		t.Fatal("expected CancelByPath on parent directory to cancel matching child upload")
	}
	select {
	case <-releasedCh:
	default:
		t.Fatal("CancelByPath returned before running upload goroutine finished releasing handle")
	}
}

func TestChunkCachePrefetchRangePopulatesBlocks(t *testing.T) {
	cc := NewChunkCache(16, 512)
	payload := bytes.Repeat([]byte("ABCDEFGH"), ChunkBlockSize*4/8)
	ver := FileVersion{MtimeNs: 1000, Size: int64(len(payload)), Valid: true}

	calls := 0
	cc.PrefetchRange("/big.bin", ver, 0, ChunkBlockSize*2, func(buf []byte, off int64) (int, int) {
		calls++
		return copy(buf, payload[off:]), 0
	})
	if calls != 1 {
		t.Fatalf("expected 1 prefetch call, got %d", calls)
	}
	// Second prefetch on already-cached block must be a no-op.
	cc.PrefetchRange("/big.bin", ver, 0, ChunkBlockSize*2, func(buf []byte, off int64) (int, int) {
		calls++
		return copy(buf, payload[off:]), 0
	})
	if calls != 1 {
		t.Fatalf("expected cached prefetch to skip network, calls=%d", calls)
	}
	dst := make([]byte, ChunkBlockSize)
	n := cc.Read("/big.bin", ver, dst, 0, nil, func(buf []byte, off int64) (int, int) {
		t.Fatal("unexpected network fetch after prefetch")
		return 0, 0
	})
	if n != ChunkBlockSize || !bytes.Equal(dst, payload[:ChunkBlockSize]) {
		t.Fatalf("prefetched read mismatch: n=%d", n)
	}
}
