//go:build windows

package winfspnative

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

type memNode struct {
	name  string
	isDir bool
	data  []byte
	attrs uint32
	mtime uint64
}

type memFS struct {
	mu    sync.Mutex
	nodes map[string]*memNode
}

func newMemFS() *memFS {
	now := UnixNsToFileTime(time.Now().UnixNano())
	return &memFS{
		nodes: map[string]*memNode{
			`\`: {name: `\`, isDir: true, attrs: 0x10, mtime: now},
		},
	}
}

func (m *memFS) norm(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if p == "" || p == `\` {
		return `\`
	}
	if !strings.HasPrefix(p, `\`) {
		p = `\` + p
	}
	return strings.ToLower(p)
}

func (m *memFS) GetVolumeInfo(vi *VolumeInfo) NTSTATUS {
	vi.TotalSize = 1024 * 1024 * 1024
	vi.FreeSize = 512 * 1024 * 1024
	vi.SetVolumeLabel("MemFS")
	return StatusSuccess
}

func (m *memFS) GetSecurityByName(fileName string, pFileAttrs *uint32, sdBuf uintptr, pSDSize uintptr) NTSTATUS {
	m.mu.Lock()
	n, ok := m.nodes[m.norm(fileName)]
	m.mu.Unlock()
	if !ok {
		return StatusObjectNameNotFound
	}
	if pFileAttrs != nil {
		*pFileAttrs = n.attrs
	}
	sd, err := GetCachedSecurityDescriptor(false)
	if err != nil {
		return StatusInternalError
	}
	return CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (m *memFS) Create(fileName string, createOptions, grantedAccess, fileAttrs uint32, allocationSize uint64, openInfo *OpenFileInfo) (interface{}, NTSTATUS) {
	key := m.norm(fileName)
	isDir := (createOptions & FileDirectoryFile) != 0
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.nodes[key]; exists {
		return nil, StatusObjectNameCollision
	}
	attrs := fileAttrs
	if isDir {
		attrs |= 0x10
	} else if attrs == 0 {
		attrs = 0x80
	}
	node := &memNode{
		name:  path.Base(strings.ReplaceAll(fileName, `\`, "/")),
		isDir: isDir,
		attrs: attrs,
		mtime: UnixNsToFileTime(time.Now().UnixNano()),
	}
	m.nodes[key] = node
	openInfo.FileInfo = m.toFileInfo(node)
	openInfo.SetNormalizedName(fileName)
	return key, StatusSuccess
}

func (m *memFS) Open(fileName string, createOptions, grantedAccess uint32, openInfo *OpenFileInfo) (interface{}, NTSTATUS) {
	key := m.norm(fileName)
	m.mu.Lock()
	node, ok := m.nodes[key]
	m.mu.Unlock()
	if !ok {
		return nil, StatusObjectNameNotFound
	}
	openInfo.FileInfo = m.toFileInfo(node)
	openInfo.SetNormalizedName(fileName)
	return key, StatusSuccess
}

func (m *memFS) Overwrite(ctx interface{}, fileAttrs uint32, replaceAttrs bool, allocationSize uint64, fi *FileInfo) NTSTATUS {
	key := ctx.(string)
	m.mu.Lock()
	defer m.mu.Unlock()
	node := m.nodes[key]
	if node == nil {
		return StatusObjectNameNotFound
	}
	node.data = nil
	*fi = m.toFileInfo(node)
	return StatusSuccess
}

func (m *memFS) Cleanup(ctx interface{}, fileName string, flags uint32) {
	if (flags & CleanupDelete) != 0 {
		m.mu.Lock()
		delete(m.nodes, ctx.(string))
		m.mu.Unlock()
	}
}

func (m *memFS) Close(ctx interface{}) {}

func (m *memFS) Read(ctx interface{}, buf []byte, offset uint64) (uint32, NTSTATUS) {
	key := ctx.(string)
	m.mu.Lock()
	node := m.nodes[key]
	m.mu.Unlock()
	if node == nil {
		return 0, StatusObjectNameNotFound
	}
	if int(offset) >= len(node.data) {
		return 0, StatusEndOfFile
	}
	n := copy(buf, node.data[offset:])
	return uint32(n), StatusSuccess
}

func (m *memFS) Write(ctx interface{}, buf []byte, offset uint64, writeToEOF, constrainedIO bool, fi *FileInfo) (uint32, NTSTATUS) {
	key := ctx.(string)
	m.mu.Lock()
	defer m.mu.Unlock()
	node := m.nodes[key]
	if node == nil {
		return 0, StatusObjectNameNotFound
	}
	off := int(offset)
	if writeToEOF {
		off = len(node.data)
	}
	end := off + len(buf)
	if end > len(node.data) {
		if constrainedIO {
			end = len(node.data)
		} else {
			grown := make([]byte, end)
			copy(grown, node.data)
			node.data = grown
		}
	}
	n := copy(node.data[off:end], buf)
	*fi = m.toFileInfo(node)
	return uint32(n), StatusSuccess
}

func (m *memFS) Flush(ctx interface{}, fi *FileInfo) NTSTATUS {
	if ctx != nil && fi != nil {
		return m.GetFileInfo(ctx, fi)
	}
	return StatusSuccess
}

func (m *memFS) GetFileInfo(ctx interface{}, fi *FileInfo) NTSTATUS {
	key := ctx.(string)
	m.mu.Lock()
	node := m.nodes[key]
	m.mu.Unlock()
	if node == nil {
		return StatusObjectNameNotFound
	}
	*fi = m.toFileInfo(node)
	return StatusSuccess
}

func (m *memFS) SetBasicInfo(ctx interface{}, fileAttrs uint32, ctime, atime, mtime, chgTime uint64, fi *FileInfo) NTSTATUS {
	return m.GetFileInfo(ctx, fi)
}

func (m *memFS) SetFileSize(ctx interface{}, newSize uint64, setAllocationSize bool, fi *FileInfo) NTSTATUS {
	key := ctx.(string)
	m.mu.Lock()
	defer m.mu.Unlock()
	node := m.nodes[key]
	if node == nil {
		return StatusObjectNameNotFound
	}
	if !setAllocationSize {
		if int(newSize) < len(node.data) {
			node.data = node.data[:newSize]
		} else if int(newSize) > len(node.data) {
			grown := make([]byte, newSize)
			copy(grown, node.data)
			node.data = grown
		}
	}
	*fi = m.toFileInfo(node)
	return StatusSuccess
}

func (m *memFS) CanDelete(ctx interface{}, fileName string) NTSTATUS { return StatusSuccess }
func (m *memFS) SetDelete(ctx interface{}, fileName string, deleteFile bool) NTSTATUS {
	return StatusSuccess
}
func (m *memFS) Rename(ctx interface{}, fileName, newFileName string, replaceIfExists bool) NTSTATUS {
	return StatusSuccess
}
func (m *memFS) GetSecurity(ctx interface{}, sdBuf uintptr, pSDSize uintptr) NTSTATUS {
	sd, err := GetCachedSecurityDescriptor(false)
	if err != nil {
		return StatusInternalError
	}
	return CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (m *memFS) GetDirInfoByName(ctx interface{}, fileName string) (DirEntry, NTSTATUS) {
	m.mu.Lock()
	node, ok := m.nodes[m.norm(fileName)]
	m.mu.Unlock()
	if !ok {
		return DirEntry{}, StatusObjectNameNotFound
	}
	return DirEntry{Name: node.name, Info: m.toFileInfo(node)}, StatusSuccess
}

func (m *memFS) ReadDirectory(ctx interface{}, pattern, marker string, addFn func(name string, fi FileInfo) bool) NTSTATUS {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, n := range m.nodes {
		if k == `\` {
			continue
		}
		if !addFn(n.name, m.toFileInfo(n)) {
			break
		}
	}
	return StatusSuccess
}

func (m *memFS) toFileInfo(n *memNode) FileInfo {
	return FileInfo{
		FileAttributes: n.attrs,
		FileSize:       uint64(len(n.data)),
		AllocationSize: uint64(len(n.data)),
		CreationTime:   n.mtime,
		LastAccessTime: n.mtime,
		LastWriteTime:  n.mtime,
		ChangeTime:     n.mtime,
	}
}

func TestMemFSReadWriteAndDirInfo(t *testing.T) {
	fs := newMemFS()
	var ofi OpenFileInfo
	var raw [128]uint16
	ofi.NormalizedName = uintptr(unsafe.Pointer(&raw[0]))
	ofi.NormalizedNameSize = uint16(len(raw) * 2)

	ctx, st := fs.Create(`\Hello.txt`, FileNonDirectoryFile, 0x40000000, 0x80, 0, &ofi)
	if st != StatusSuccess {
		t.Fatalf("Create failed: 0x%X", st)
	}
	payload := []byte("LanDrive v2.2.0 native WinFsp")
	var fi FileInfo
	nw, st := fs.Write(ctx, payload, 0, false, false, &fi)
	if st != StatusSuccess || nw != uint32(len(payload)) {
		t.Fatalf("Write failed: nw=%d st=0x%X", nw, st)
	}

	readBuf := make([]byte, len(payload))
	nr, st := fs.Read(ctx, readBuf, 0)
	if st != StatusSuccess || nr != uint32(len(payload)) || !bytes.Equal(readBuf, payload) {
		t.Fatalf("Read mismatch: nr=%d st=0x%X data=%q", nr, st, string(readBuf))
	}

	var got []string
	st = fs.ReadDirectory(`\`, "", "", func(name string, info FileInfo) bool {
		got = append(got, name)
		return true
	})
	if st != StatusSuccess || len(got) != 1 || got[0] != "Hello.txt" {
		t.Fatalf("ReadDirectory unexpected: st=0x%X got=%v", st, got)
	}

	// Verify panic recovery contract works via static callback table initialization.
	initGlobalCallbacks()
	if globalIface.Create == 0 || globalIface.ReadDirectory == 0 || globalIface.SetDelete == 0 {
		t.Fatal("global static callback table was not populated")
	}

	// Verify BuildDirInfo header sizing.
	di := BuildDirInfo("Hello.txt", fi)
	hdr := (*DirInfoHeader)(unsafe.Pointer(&di[0]))
	if int(hdr.Size) != len(di) || len(di) != DirInfoHeaderSize+len("Hello.txt")*2 {
		t.Fatalf("unexpected DirInfo size: hdr=%d len=%d", hdr.Size, len(di))
	}
}

func TestGlobalCallbacksSingletonAndHostRegistry(t *testing.T) {
	initGlobalCallbacks()
	first := globalIface
	initGlobalCallbacks()
	if first != globalIface {
		t.Fatal("global callback table must be initialized exactly once")
	}
	h, err := NewHost(newMemFS(), HostOptions{VolumeName: "Test"})
	if err != nil {
		t.Fatal(err)
	}
	cid := h.storeCtx("payload")
	if v, ok := h.loadCtx(cid); !ok || v != "payload" {
		t.Fatalf("loadCtx failed: ok=%v v=%v", ok, v)
	}
	h.deleteCtx(cid)
	if _, ok := h.loadCtx(cid); ok {
		t.Fatal("expected ctx deleted")
	}
}

func TestLiveWinFspMemFSMount(t *testing.T) {
	if strings.TrimSpace(os.Getenv("LANDRIVE_LIVE_WINFSP_TEST")) != "1" {
		t.Skip("set LANDRIVE_LIVE_WINFSP_TEST=1 to run live WinFsp mount test")
	}
	if err := EnsureLoaded(); err != nil {
		t.Skipf("WinFsp not available: %v", err)
	}

	var mountLetter string
	for _, ch := range []byte{'W', 'V', 'U', 'T', 'S', 'R', 'Q'} {
		cand := string(ch) + ":"
		if _, err := os.Stat(cand + `\`); err != nil && os.IsNotExist(err) {
			mountLetter = cand
			break
		} else if err != nil {
			// Check if drive root simply does not exist (ERROR_PATH_NOT_FOUND / ERROR_INVALID_DRIVE)
			mountLetter = cand
			break
		}
	}
	if mountLetter == "" {
		t.Skip("no free drive letter found in Q:-W:")
	}

	h, err := NewHost(newMemFS(), HostOptions{
		VolumeName:          "LDLiveTest",
		FileSystemName:      "NTFS",
		FileInfoTimeoutMs:   1000,
		ThreadCount:         4,
		SupportsPosixDelete: true,
	})
	if err != nil {
		t.Fatalf("NewHost failed: %v", err)
	}
	if err := h.Mount(mountLetter); err != nil {
		t.Fatalf("Mount(%s) failed: %v", mountLetter, err)
	}
	defer func() {
		_ = h.Unmount()
	}()

	root := mountLetter + `\`
	var statErr error
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr = os.Stat(root); statErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if statErr != nil {
		t.Fatalf("os.Stat(%s) failed (Error 1338 check): %v", root, statErr)
	}

	if _, err := os.ReadDir(root); err != nil {
		t.Fatalf("os.ReadDir(%s) failed: %v", root, err)
	}

	testFile := filepath.Join(root, "live_check.txt")
	want := []byte("LanDrive v2.2.1 WinFsp Native OK")
	if err := os.WriteFile(testFile, want, 0644); err != nil {
		t.Fatalf("os.WriteFile failed: %v", err)
	}
	got, err := os.ReadFile(testFile)
	if err != nil {
		t.Fatalf("os.ReadFile failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("content mismatch: got %q want %q", string(got), string(want))
	}
	if fi, err := os.Stat(testFile); err != nil || fi.Size() != int64(len(want)) {
		t.Fatalf("os.Stat(%s) failed: fi=%v err=%v", testFile, fi, err)
	}
	if err := os.Remove(testFile); err != nil {
		t.Fatalf("os.Remove failed: %v", err)
	}

	// Regression test for Error 6 (ERROR_INVALID_HANDLE) when two handles open the same directory
	// and the second handle closes while the first handle remains open.
	assertDualOpen := func(dirPath string) {
		h1, err := os.Open(dirPath)
		if err != nil {
			t.Fatalf("dual-open h1 os.Open(%s) failed: %v", dirPath, err)
		}
		defer h1.Close()

		h2, err := os.Open(dirPath)
		if err != nil {
			t.Fatalf("dual-open h2 os.Open(%s) failed: %v", dirPath, err)
		}
		if _, err := h2.Stat(); err != nil {
			_ = h2.Close()
			t.Fatalf("dual-open h2.Stat(%s) failed: %v", dirPath, err)
		}
		if _, err := h2.Readdir(-1); err != nil {
			_ = h2.Close()
			t.Fatalf("dual-open h2.Readdir(%s) failed: %v", dirPath, err)
		}
		if err := h2.Close(); err != nil {
			t.Fatalf("dual-open h2.Close(%s) failed: %v", dirPath, err)
		}

		// h1 is still open; Stat, ReadDir, and opening a 3rd handle MUST all succeed (never Error 6).
		if _, err := h1.Stat(); err != nil {
			t.Fatalf("dual-open h1.Stat(%s) after h2 close failed: %v", dirPath, err)
		}
		if _, err := os.ReadDir(dirPath); err != nil {
			t.Fatalf("dual-open os.ReadDir(%s) after h2 close failed: %v", dirPath, err)
		}
		h3, err := os.Open(dirPath)
		if err != nil {
			t.Fatalf("dual-open h3 os.Open(%s) failed: %v", dirPath, err)
		}
		if _, err := h3.Stat(); err != nil {
			_ = h3.Close()
			t.Fatalf("dual-open h3.Stat(%s) failed: %v", dirPath, err)
		}
		if _, err := h3.Readdir(-1); err != nil {
			_ = h3.Close()
			t.Fatalf("dual-open h3.Readdir(%s) failed: %v", dirPath, err)
		}
		_ = h3.Close()
	}

	assertDualOpen(root)

	subDir := filepath.Join(root, "sub")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("os.Mkdir(%s) failed: %v", subDir, err)
	}
	subFile := filepath.Join(subDir, "demo.txt")
	if err := os.WriteFile(subFile, []byte("ok"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%s) failed: %v", subFile, err)
	}
	assertDualOpen(subDir)
	if err := os.Remove(subFile); err != nil {
		t.Fatalf("os.Remove(%s) failed: %v", subFile, err)
	}
	if err := os.Remove(subDir); err != nil {
		t.Fatalf("os.Remove(%s) failed: %v", subDir, err)
	}

	// Regression test for transient STATUS_DELETE_PENDING (ERROR_ACCESS_DENIED) right after recursive delete.
	for i := 0; i < 20; i++ {
		loopDir := filepath.Join(root, fmt.Sprintf("del_loop_%d", i))
		if err := os.Mkdir(loopDir, 0755); err != nil {
			t.Fatalf("iter %d os.Mkdir failed: %v", i, err)
		}
		loopFile := filepath.Join(loopDir, "payload.bin")
		if err := os.WriteFile(loopFile, []byte("delete-race-check"), 0644); err != nil {
			t.Fatalf("iter %d os.WriteFile failed: %v", i, err)
		}
		if err := os.RemoveAll(loopDir); err != nil {
			t.Fatalf("iter %d os.RemoveAll failed: %v", i, err)
		}
		if _, err := os.Stat(loopDir); !os.IsNotExist(err) {
			t.Fatalf("iter %d expected os.IsNotExist immediately after RemoveAll, got: %v (isPermission=%v)", i, err, os.IsPermission(err))
		}
	}
}
