package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/billziss-gh/cgofuse/fuse"
	"github.com/hirochachacha/go-smb2"
	"landrive/client/internal/config"
	"landrive/client/internal/transport"
	"landrive/client/internal/upload"
)

func TestChunkCacheRandomSeekNoReadAmplificationAndCrossHandleReuse(t *testing.T) {
	// Simulate an 800 KB PPTX file
	fileData := make([]byte, 800*1024)
	for i := range fileData {
		fileData[i] = byte((i*31 + 17) & 0xFF)
	}
	ver := FileVersion{MtimeNs: 1000, Size: int64(len(fileData)), Valid: true}

	cache := NewChunkCache(16, 256)
	var fetchedBytes atomic.Int64
	var fetchCalls atomic.Int32

	fetchFn := func(buf []byte, off int64) (int, int) {
		fetchCalls.Add(1)
		if off >= int64(len(fileData)) {
			return 0, 0
		}
		n := copy(buf, fileData[off:])
		fetchedBytes.Add(int64(n))
		return n, 0
	}

	// Handle 1 performs scattered 4KB random reads (ZIP/PPTX pattern)
	c1 := &ReadCursor{}
	offsets := []int64{790 * 1024, 0, 400 * 1024, 790 * 1024, 4096, 400*1024 + 4096}
	dst := make([]byte, 4096)
	for _, off := range offsets {
		n := cache.Read("/slides/demo.pptx", ver, dst, off, c1, fetchFn)
		if n != 4096 {
			t.Fatalf("read at %d returned %d bytes, want 4096", off, n)
		}
		if !bytes.Equal(dst, fileData[off:off+4096]) {
			t.Fatalf("data mismatch at offset %d", off)
		}
	}

	// Only 3 distinct 64KB blocks should have been fetched: block 0 (64KB), block 6 (64KB), and EOF tail block 12 (32KB) = 160KB total
	if got := fetchCalls.Load(); got != 3 {
		t.Fatalf("expected 3 aligned 64KB block fetches, got %d", got)
	}
	wantBytes := int64(2*ChunkBlockSize + 32*1024)
	if got := fetchedBytes.Load(); got != wantBytes {
		t.Fatalf("expected %d fetched bytes (no 256KB amplification), got %d", wantBytes, got)
	}

	// Handle 2 (simulating PowerPoint opening after Defender/Explorer) re-reads same regions -> 0 network calls!
	c2 := &ReadCursor{}
	for _, off := range offsets {
		n := cache.Read("/slides/demo.pptx", ver, dst, off, c2, fetchFn)
		if n != 4096 || !bytes.Equal(dst, fileData[off:off+4096]) {
			t.Fatalf("cross-handle cached read mismatch at %d", off)
		}
	}
	if got := fetchCalls.Load(); got != 3 {
		t.Fatalf("expected 0 extra fetches on cross-handle reopen, got total %d", got)
	}

	// Remote modification updates MtimeNs -> old blocks MUST be invalidated immediately
	fileData[0] = 0xAA
	ver2 := FileVersion{MtimeNs: 2000, Size: int64(len(fileData)), Valid: true}
	cache.ValidateFile("/slides/demo.pptx", ver2)

	n := cache.Read("/slides/demo.pptx", ver2, dst, 0, c2, fetchFn)
	if n != 4096 || dst[0] != 0xAA {
		t.Fatalf("expected fresh byte 0xAA after remote mtime change, got 0x%X (n=%d)", dst[0], n)
	}
	if got := fetchCalls.Load(); got != 4 {
		t.Fatalf("expected 4th fetch after version bump, got %d", got)
	}
}

func TestChunkCacheSequentialAdaptiveBurstAndLRU(t *testing.T) {
	fileData := make([]byte, 512*1024)
	for i := range fileData {
		fileData[i] = byte(i & 0xFF)
	}
	ver := FileVersion{MtimeNs: 555, Size: int64(len(fileData)), Valid: true}
	cache := NewChunkCache(16, 256) // seqBlocks = 4 (256 KB)

	var maxFetchSize int
	var fetchCalls int
	fetchFn := func(buf []byte, off int64) (int, int) {
		fetchCalls++
		if len(buf) > maxFetchSize {
			maxFetchSize = len(buf)
		}
		if off >= int64(len(fileData)) {
			return 0, 0
		}
		return copy(buf, fileData[off:]), 0
	}

	cur := &ReadCursor{}
	buf := make([]byte, 64*1024)
	for off := int64(0); off < int64(len(fileData)); off += 64 * 1024 {
		n := cache.Read("/big.bin", ver, buf, off, cur, fetchFn)
		if n != len(buf) || !bytes.Equal(buf, fileData[off:off+int64(n)]) {
			t.Fatalf("sequential read mismatch at %d", off)
		}
	}
	if maxFetchSize < 256*1024 {
		t.Fatalf("expected adaptive sequential burst >= 256KB, got %d", maxFetchSize)
	}
	if fetchCalls > 4 {
		t.Fatalf("expected <= 4 RPC calls for 512KB sequential read, got %d", fetchCalls)
	}
}

func TestMetaCacheDirPopulatesAttrsAndInvalidation(t *testing.T) {
	mc := NewMetaCache(500)
	mc.PutDir("/docs", []CachedAttr{
		{Name: "a.pptx", Size: 1234, ModifyTimeNs: 999},
	})

	attr, exists, hit := mc.GetAttr("/docs/a.pptx")
	if !hit || !exists || attr.Size != 1234 {
		t.Fatalf("expected child attr cached from PutDir, got hit=%v exists=%v attr=%+v", hit, exists, attr)
	}

	mc.PutNotFound("/docs/~$a.pptx")
	_, exists, hit = mc.GetAttr("/docs/~$a.pptx")
	if !hit || exists {
		t.Fatalf("expected negative cache hit for non-existent file")
	}

	mc.Invalidate("/docs/a.pptx")
	if _, _, hit = mc.GetAttr("/docs/a.pptx"); hit {
		t.Fatalf("expected attr invalidated")
	}
	if _, ok := mc.GetDir("/docs"); ok {
		t.Fatalf("expected parent dir invalidated")
	}

	mc.PutNotFound("/docs/temp.tmp")
	time.Sleep(550 * time.Millisecond)
	if _, _, hit = mc.GetAttr("/docs/temp.tmp"); hit {
		t.Fatalf("expected expired cache miss")
	}
}

func TestDiskCachePersistenceAndVersionInvalidation(t *testing.T) {
	dir := t.TempDir()
	fileData := make([]byte, 160*1024)
	for i := range fileData {
		fileData[i] = byte((i*13 + 7) & 0xFF)
	}
	ver := FileVersion{MtimeNs: 123456789, Size: int64(len(fileData)), Valid: true}

	dc := NewDiskCache(dir, 16)
	c1 := NewChunkCacheWithDisk("drv-1", 16, 256, dc)

	var fetches atomic.Int32
	fetchFn := func(buf []byte, off int64) (int, int) {
		fetches.Add(1)
		return copy(buf, fileData[off:]), 0
	}

	dst := make([]byte, 4096)
	cur := &ReadCursor{}
	if n := c1.Read("/photos/img1.jpg", ver, dst, 0, cur, fetchFn); n != 4096 || !bytes.Equal(dst, fileData[:4096]) {
		t.Fatalf("initial read failed")
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", fetches.Load())
	}

	// Wait briefly for async SSD write, then simulate full client restart (fresh empty RAM ChunkCache!)
	time.Sleep(150 * time.Millisecond)
	dc.Close()

	dc2 := NewDiskCache(dir, 16)
	defer dc2.Close()
	c2 := NewChunkCacheWithDisk("drv-1", 16, 256, dc2)

	dst2 := make([]byte, 4096)
	if n := c2.Read("/photos/img1.jpg", ver, dst2, 0, &ReadCursor{}, fetchFn); n != 4096 || !bytes.Equal(dst2, fileData[:4096]) {
		t.Fatalf("persisted SSD read failed")
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 0 network fetches after restart (SSD L2 hit), got %d", fetches.Load())
	}

	// Remote file modified -> new MtimeNs must bypass old SSD block and fetch fresh data
	fileData[0] = 0xEE
	ver2 := FileVersion{MtimeNs: 987654321, Size: int64(len(fileData)), Valid: true}
	if n := c2.Read("/photos/img1.jpg", ver2, dst2, 0, &ReadCursor{}, fetchFn); n != 4096 || dst2[0] != 0xEE {
		t.Fatalf("expected fresh byte 0xEE on version change, got 0x%X", dst2[0])
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2nd fetch on remote version change, got %d", fetches.Load())
	}

	dc2.Clear()
	if st := dc2.Stats(); st.UsedBytes != 0 || st.FileCount != 0 {
		t.Fatalf("expected empty disk cache after Clear, got %+v", st)
	}
}

func TestAsyncUploadStageAndPendingOverlay(t *testing.T) {
	if !IsSyncOnlyFileName("/docs/~$report.pptx") || !IsSyncOnlyFileName("/a/b/save.tmp") {
		t.Fatalf("expected Office temp files to stay synchronous")
	}
	if IsSyncOnlyFileName("/videos/demo.mp4") || IsSyncOnlyFileName("/docs/report.pptx") {
		t.Fatalf("expected regular user files to be eligible for async background upload")
	}

	mgr := upload.NewManager()

	sf, sp, err := CreateStageFile("test")
	if err != nil {
		t.Fatalf("CreateStageFile failed: %v", err)
	}
	payload := make([]byte, 512*1024)
	if _, err := sf.Write(payload); err != nil {
		t.Fatalf("write stage failed: %v", err)
	}
	_ = sf.Close()

	gate := make(chan struct{})
	done := make(chan bool, 1)

	_, err = mgr.EnqueueStagedUpload(upload.StagedUploadReq{
		DriveID:     "drv-test",
		DriveLetter: "V:",
		RelPath:     "/videos/demo.mp4",
		StagePath:   sp,
		TotalBytes:  int64(len(payload)),
		ModTime:     time.Now(),
		UploadFn: func(ctx context.Context, relPath, stagePath string, onProgress func(int64)) error {
			onProgress(256 * 1024)
			<-gate
			onProgress(int64(len(payload)))
			return nil
		},
		OnDone: func(relPath string, ok bool) {
			done <- ok
		},
	})
	if err != nil {
		t.Fatalf("EnqueueStagedUpload failed: %v", err)
	}

	pend, ok := mgr.LookupPending("drv-test", "/VIDEOS/DEMO.MP4")
	if !ok || pend.Size != int64(len(payload)) {
		t.Fatalf("expected case-insensitive pending overlay hit, got ok=%v pend=%+v", ok, pend)
	}
	if list := mgr.ListPendingInDir("drv-test", "/videos"); len(list) != 1 || list[0].Name != "demo.mp4" {
		t.Fatalf("expected pending overlay in dir listing, got %+v", list)
	}

	close(gate)
	select {
	case ok := <-done:
		if !ok {
			t.Fatalf("expected staged upload success")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for staged upload")
	}

	if _, still := mgr.LookupPending("drv-test", "/videos/demo.mp4"); still {
		t.Fatalf("expected pending overlay cleared after completion")
	}
	if _, statErr := os.Stat(sp); !os.IsNotExist(statErr) {
		t.Fatalf("expected local stage file cleaned up after completion")
	}
}

func TestMountModeResolution(t *testing.T) {
	if !resolveMountAsNetwork("", true) {
		t.Fatalf("expected empty drive mode with global=network to resolve to network")
	}
	if resolveMountAsNetwork("", false) {
		t.Fatalf("expected empty drive mode with global=local to resolve to local")
	}
	if resolveMountAsNetwork("local", true) {
		t.Fatalf("expected explicit drive mode=local to override global=network")
	}
	if !resolveMountAsNetwork("network", false) {
		t.Fatalf("expected explicit drive mode=network to override global=local")
	}
}

func TestPendingModTimePreservationDuringBackgroundUpload(t *testing.T) {
	mgr := upload.NewManager()

	sf, sp, err := CreateStageFile("mtime-test")
	if err != nil {
		t.Fatalf("CreateStageFile failed: %v", err)
	}
	payload := make([]byte, 300*1024)
	if _, err := sf.Write(payload); err != nil {
		t.Fatalf("write stage failed: %v", err)
	}
	_ = sf.Close()

	origMtime := time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC)
	updatedMtime := time.Date(2026, 3, 20, 8, 15, 42, 0, time.UTC)

	gate := make(chan struct{})
	done := make(chan time.Time, 1)

	_, err = mgr.EnqueueStagedUpload(upload.StagedUploadReq{
		DriveID:     "drv-nas",
		DriveLetter: "U:",
		RelPath:     "/Clash/hy2-home.yaml",
		StagePath:   sp,
		TotalBytes:  int64(len(payload)),
		ModTime:     origMtime,
		UploadFn: func(ctx context.Context, relPath, stagePath string, onProgress func(int64)) error {
			<-gate
			if pend, ok := mgr.LookupPending("drv-nas", "/Clash/hy2-home.yaml"); ok {
				done <- pend.ModTime
			} else {
				done <- time.Time{}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("EnqueueStagedUpload failed: %v", err)
	}

	if !mgr.UpdatePendingModTime("drv-nas", "/clash/HY2-HOME.YAML", updatedMtime) {
		t.Fatalf("expected UpdatePendingModTime to match case-insensitively")
	}
	pend, ok := mgr.LookupPending("drv-nas", "/Clash/hy2-home.yaml")
	if !ok || !pend.ModTime.Equal(updatedMtime) {
		t.Fatalf("expected updated mtime %v, got ok=%v mtime=%v", updatedMtime, ok, pend.ModTime)
	}

	close(gate)
	select {
	case gotMtime := <-done:
		if !gotMtime.Equal(updatedMtime) {
			t.Fatalf("expected upload worker to observe updated mtime %v, got %v", updatedMtime, gotMtime)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for upload worker")
	}
}

func TestSMBConnErrDetection(t *testing.T) {
	if !isSMBConnErr(io.EOF) {
		t.Fatalf("expected io.EOF to be treated as SMB connection error")
	}
	if !isSMBConnErr(errors.New("connection error: wsarecv: An existing connection was forcibly closed by the remote host")) {
		t.Fatalf("expected forcibly closed error to trigger SMB reconnect")
	}
	if !isSMBConnErr(&os.PathError{Op: "readdir", Path: `foo\bar`, Err: errors.New("response error: The network name was deleted.")}) {
		t.Fatalf("expected network name deleted error to trigger SMB reconnect")
	}
	if !isSMBConnErr(&os.PathError{Op: "stat", Path: `foo\bar`, Err: errors.New("session expired")}) {
		t.Fatalf("expected session expired error to trigger SMB reconnect")
	}
	if isSMBConnErr(os.ErrNotExist) || isSMBConnErr(os.ErrPermission) {
		t.Fatalf("expected normal filesystem errors not to trigger SMB reconnect")
	}
	// Regression: path components like "branch-session" or "transport" must NEVER trigger false reconnects!
	falseCases := []error{
		&os.PathError{Op: "stat", Path: `00-AI\Antigravity_Data\dot_gemini_antigravity\skills\branch-session\CACHEDIR.TAG`, Err: os.ErrNotExist},
		&os.PathError{Op: "stat", Path: `00-AI\自编译LAN共享程序\client\internal\transport\CACHEDIR.TAG`, Err: os.ErrNotExist},
		&os.PathError{Op: "stat", Path: `foo\session\transport\eof\aborted\bar`, Err: errors.New("file does not exist")},
	}
	for _, err := range falseCases {
		if isSMBConnErr(err) {
			t.Fatalf("expected normal PathError not to trigger SMB reconnect: %v", err)
		}
	}
}

func TestRenamePendingAtomicRfpartUpload(t *testing.T) {
	mgr := upload.NewManager()

	sf, sp, err := CreateStageFile("rfpart-test")
	if err != nil {
		t.Fatalf("CreateStageFile failed: %v", err)
	}
	payload := make([]byte, 320*1024)
	if _, err := sf.Write(payload); err != nil {
		t.Fatalf("write stage failed: %v", err)
	}
	_ = sf.Close()

	uploadedTarget := make(chan string, 2)
	doneTarget := make(chan string, 2)
	releaseUpload := make(chan struct{})

	rfpartRel := "/18-软件安装包/LanDrive/.LanDrive-Client-Setup.exe.33684-1797823329416-3.rfpart"
	finalRel := "/18-软件安装包/LanDrive/LanDrive-Client-Setup.exe"

	_, err = mgr.EnqueueStagedUpload(upload.StagedUploadReq{
		DriveID:     "drv-ld",
		DriveLetter: "Z:",
		RelPath:     rfpartRel,
		StagePath:   sp,
		TotalBytes:  int64(len(payload)),
		ModTime:     time.Now(),
		UploadFn: func(ctx context.Context, relPath, stagePath string, onProgress func(int64)) error {
			select {
			case <-releaseUpload:
			case <-ctx.Done():
				return ctx.Err()
			}
			uploadedTarget <- relPath
			onProgress(int64(len(payload)))
			return nil
		},
		OnDone: func(relPath string, ok bool) {
			if ok {
				doneTarget <- relPath
			}
		},
	})
	if err != nil {
		t.Fatalf("EnqueueStagedUpload failed: %v", err)
	}

	// Simulate Files App immediately renaming .rfpart -> LanDrive-Client-Setup.exe within the 250ms grace window
	found, wasRunning := mgr.RenamePending("drv-ld", rfpartRel, finalRel, "Z:")
	if !found || wasRunning {
		t.Fatalf("expected queued pending rename (found=%v wasRunning=%v)", found, wasRunning)
	}
	if _, oldStill := mgr.LookupPending("drv-ld", rfpartRel); oldStill {
		t.Fatalf("expected old .rfpart overlay removed immediately on rename")
	}
	if pend, ok := mgr.LookupPending("drv-ld", finalRel); !ok || pend.Size != int64(len(payload)) || pend.Name != "LanDrive-Client-Setup.exe" {
		t.Fatalf("expected final overlay to reflect renamed file, got ok=%v pend=%+v", ok, pend)
	}
	close(releaseUpload)

	select {
	case got := <-uploadedTarget:
		if got != finalRel {
			t.Fatalf("expected upload directly to %q, got %q", finalRel, got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for renamed upload")
	}
	select {
	case gotDone := <-doneTarget:
		if gotDone != finalRel {
			t.Fatalf("expected OnDone for %q, got %q", finalRel, gotDone)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for OnDone")
	}
}

func TestWatchdogEndpointAndAuthClassification(t *testing.T) {
	cases := []struct {
		drv      config.DriveConfig
		wantHost string
		wantPort int
	}{
		{config.DriveConfig{Protocol: config.ProtoLanDrive, ServerAddr: "172.16.29.146:9443"}, "172.16.29.146", 9443},
		{config.DriveConfig{Protocol: config.ProtoLanDrive, ServerAddr: "172.16.29.146"}, "172.16.29.146", 9443},
		{config.DriveConfig{Protocol: config.ProtoSMB, Host: "192.168.5.173"}, "192.168.5.173", 445},
		{config.DriveConfig{Protocol: config.ProtoSFTP, Host: "10.0.0.8", Port: 2222}, "10.0.0.8", 2222},
		{config.DriveConfig{Protocol: config.ProtoWebDAV, BaseURL: "https://nas.local:5006/dav"}, "nas.local", 5006},
		{config.DriveConfig{Protocol: config.ProtoWebDAV, BaseURL: "http://nas.local/dav"}, "nas.local", 80},
	}
	for _, tc := range cases {
		h, p := extractDriveEndpoint(&tc.drv)
		if h != tc.wantHost || p != tc.wantPort {
			t.Fatalf("extractDriveEndpoint(%+v) = (%q, %d), want (%q, %d)", tc.drv, h, p, tc.wantHost, tc.wantPort)
		}
	}

	// Genuine permanent auth / cert / config errors MUST pause watchdog.
	permanentCases := []error{
		errors.New("SMB 认证失败: response error: The attempted logon is invalid. This is either due to a bad username or authentication information."),
		errors.New("SMB 认证失败: logon failure"),
		transport.ErrUntrustedCert,
		transport.ErrFingerprintMismatch,
		errors.New("auth rejected (code=2): 用户名或密码错误"),
		errors.New("连接 SFTP 服务器 10.0.0.8:22 失败: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"),
		errors.New("WebDAV 连接测试失败: permission denied"),
		errors.New("WebDAV 健康检查失败 HTTP 401"),
		errors.New("请至少选择或添加一个 NAS SMB 共享目录"),
	}
	for _, tcErr := range permanentCases {
		if !isPermanentAuthOrCertError(tcErr) {
			t.Fatalf("expected permanent auth/cert/config error to pause watchdog: %v", tcErr)
		}
	}

	// Transient network/socket/handshake errors MUST NOT pause watchdog (even when wrapped with an "认证失败" prefix).
	transientCases := []error{
		errors.New("dial tcp 192.168.5.173:445: i/o timeout"),
		errors.New("SMB 认证失败: connection error: read tcp 192.168.5.20:54321->192.168.5.173:445: i/o timeout"),
		errors.New("SMB 认证失败: connection error: read tcp 192.168.5.20:54321->192.168.5.173:445: wsarecv: A connection attempt failed"),
		errors.New("SMB 握手连接中断: connection error: EOF"),
		errors.New("挂载 SMB 共享「Data」失败: connection error: read tcp 192.168.5.20:54321->192.168.5.173:445: connection reset by peer"),
		errors.New("连接 SFTP 服务器 10.0.0.8:22 失败: ssh: handshake failed: read tcp 10.0.0.2:55555->10.0.0.8:22: i/o timeout"),
		errors.New("WebDAV 连接测试失败: Propfind \"http://192.168.5.173:5005/\": dial tcp 192.168.5.173:5005: connectex: no route to host"),
	}
	for _, tcErr := range transientCases {
		if isPermanentAuthOrCertError(tcErr) {
			t.Fatalf("expected transient network error NOT to pause watchdog: %v", tcErr)
		}
	}
	if !pingHostICMP("127.0.0.1", time.Second) {
		t.Fatalf("expected localhost ICMP ping to succeed")
	}

	start := time.Now()
	if err := checkBackendHealth(&blockingHealthFS{delay: 2 * time.Second}, 120*time.Millisecond); err == nil {
		t.Fatalf("expected checkBackendHealth to time out on hung backend")
	}
	if time.Since(start) > 800*time.Millisecond {
		t.Fatalf("expected checkBackendHealth timeout to return promptly, took %v", time.Since(start))
	}
}

type blockingHealthFS struct {
	fuse.FileSystemBase
	readySignal
	delay time.Duration
}

func (b *blockingHealthFS) GetSpaceInfo() SpaceInfo  { return SpaceInfo{} }
func (b *blockingHealthFS) GetCacheStats() CacheStats { return CacheStats{} }
func (b *blockingHealthFS) ClearCache()              {}
func (b *blockingHealthFS) CloseBackend()            {}
func (b *blockingHealthFS) HealthCheck() error {
	time.Sleep(b.delay)
	return nil
}

func TestSMBSubdirAggregationResolve(t *testing.T) {
	sh1, sub1, al1 := normalizeSMBShareMount(`2.5寸4T\工作资料\工程图\`, "", "")
	if sh1 != "2.5寸4T" || sub1 != "工作资料/工程图" || al1 != "工程图" {
		t.Fatalf("unexpected normalize result: (%q, %q, %q)", sh1, sub1, al1)
	}
	sh2, sub2, al2 := normalizeSMBShareMount("personal_folder", "/../../照片/2026/", "我的照片")
	if sh2 != "personal_folder" || sub2 != "照片/2026" || al2 != "我的照片" {
		t.Fatalf("unexpected normalize traversal result: (%q, %q, %q)", sh2, sub2, al2)
	}

	sharedA := &smb2.Share{}
	sharedB := &smb2.Share{}
	m1 := &smbMountedShare{alias: "工程图", shareName: "2.5寸4T", subPath: "工作资料/工程图", share: sharedA}
	m2 := &smbMountedShare{alias: "视频", shareName: "2.5寸4T", subPath: "影音/视频", share: sharedA}
	m3 := &smbMountedShare{alias: "我的照片", shareName: "personal_folder", subPath: "照片/2026", share: sharedB}

	if got := len(uniqueSMBShares([]*smbMountedShare{m1, m2, m3})); got != 2 {
		t.Fatalf("expected 2 unique underlying SMB shares, got %d", got)
	}

	unionFS := &SMBUnionFS{
		shares: []*smbMountedShare{m1, m2, m3},
		byAliasLow: map[string]*smbMountedShare{
			"工程图":  m1,
			"视频":   m2,
			"我的照片": m3,
		},
	}

	if _, _, isVRoot, isEntryRoot, ok := unionFS.resolve("/"); !ok || !isVRoot || isEntryRoot {
		t.Fatalf("expected / to resolve to virtual root, got vroot=%v entryRoot=%v ok=%v", isVRoot, isEntryRoot, ok)
	}
	if ms, rel, isVRoot, isEntryRoot, ok := unionFS.resolve("/工程图"); !ok || isVRoot || !isEntryRoot || ms != m1 || rel != "工作资料/工程图" {
		t.Fatalf("expected /工程图 to be entry root at 工作资料/工程图, got rel=%q vroot=%v entryRoot=%v ok=%v", rel, isVRoot, isEntryRoot, ok)
	}
	if ms, rel, isVRoot, isEntryRoot, ok := unionFS.resolve("/工程图/A/part.dwg"); !ok || isVRoot || isEntryRoot || ms != m1 || rel != "工作资料/工程图/A/part.dwg" {
		t.Fatalf("expected nested file path under subdir, got rel=%q vroot=%v entryRoot=%v ok=%v", rel, isVRoot, isEntryRoot, ok)
	}
	if ms, rel, isVRoot, isEntryRoot, ok := unionFS.resolve("/我的照片/img.jpg"); !ok || isVRoot || isEntryRoot || ms != m3 || rel != "照片/2026/img.jpg" {
		t.Fatalf("expected cross-share subdir file path, got rel=%q vroot=%v entryRoot=%v ok=%v", rel, isVRoot, isEntryRoot, ok)
	}
	if _, _, _, _, ok := unionFS.resolve("/不存在/a.txt"); ok {
		t.Fatalf("expected unknown top-level alias not to resolve")
	}

	singleFS := &SMBUnionFS{
		singleShareRoot: true,
		shares:          []*smbMountedShare{m1},
		byAliasLow:      map[string]*smbMountedShare{"工程图": m1},
	}
	if ms, rel, isVRoot, isEntryRoot, ok := singleFS.resolve("/"); !ok || isVRoot || !isEntryRoot || ms != m1 || rel != "工作资料/工程图" {
		t.Fatalf("expected singleShareRoot / to resolve to subdir root, got rel=%q vroot=%v entryRoot=%v ok=%v", rel, isVRoot, isEntryRoot, ok)
	}
	if ms, rel, isVRoot, isEntryRoot, ok := singleFS.resolve("/part.dwg"); !ok || isVRoot || isEntryRoot || ms != m1 || rel != "工作资料/工程图/part.dwg" {
		t.Fatalf("expected singleShareRoot file to resolve inside subdir, got rel=%q vroot=%v entryRoot=%v ok=%v", rel, isVRoot, isEntryRoot, ok)
	}
}
