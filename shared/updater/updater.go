package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CurrentVersion is compiled into server and client binaries and can be overridden via -ldflags -X.
var CurrentVersion = "2.2.1"

const (
	DefaultRepo = "Freeman235/landrive"

	ModeAuto  = "auto"  // Automatically check and download/copy new updates (SHA-256 verified)
	ModeCheck = "check" // Automatically check for updates and notify user without downloading/copying
	ModeOff   = "off"   // Never auto-check (manual check button still works)

	SourceOnline  = "online"  // Online check/download via official GitHub Releases
	SourceOffline = "offline" // Offline check/copy from a local or mounted drive directory

	IntervalDaily  = "daily"  // Check once every 24 hours (default)
	IntervalWeekly = "weekly" // Check once every 7 days

	StateIdle        = "idle"
	StateChecking    = "checking"
	StateUpToDate    = "up_to_date"
	StateAvailable   = "available"
	StateDownloading = "downloading"
	StateDownloaded  = "downloaded"
	StateError       = "error"
)

// NormalizeMode validates and normalizes an update mode string, defaulting to ModeCheck.
func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeAuto:
		return ModeAuto
	case ModeOff:
		return ModeOff
	default:
		return ModeCheck
	}
}

// NormalizeSource validates and normalizes an update source string, defaulting to SourceOnline.
func NormalizeSource(source string) string {
	if strings.ToLower(strings.TrimSpace(source)) == SourceOffline {
		return SourceOffline
	}
	return SourceOnline
}

// NormalizeInterval validates and normalizes an update check interval string, defaulting to IntervalDaily.
func NormalizeInterval(interval string) string {
	if strings.ToLower(strings.TrimSpace(interval)) == IntervalWeekly {
		return IntervalWeekly
	}
	return IntervalDaily
}

// IntervalDuration maps a normalized check interval ("daily" | "weekly") to a time.Duration.
func IntervalDuration(interval string) time.Duration {
	if NormalizeInterval(interval) == IntervalWeekly {
		return 7 * 24 * time.Hour
	}
	return 24 * time.Hour
}

// NormalizeRepo returns the locked official repository DefaultRepo.
// Kept for compatibility with existing callers; external repos are intentionally disallowed.
func NormalizeRepo(_ string) string {
	return DefaultRepo
}

// CompareVersions compares two SemVer strings (e.g. "v2.0.16" vs "2.0.17").
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareVersions(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func isValidSemVerTag(s string) bool {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return false
	}
	segs := strings.Split(s, ".")
	if len(segs) < 2 || len(segs) > 4 {
		return false
	}
	for _, seg := range segs {
		if seg == "" {
			return false
		}
		if _, err := strconv.Atoi(seg); err != nil {
			return false
		}
	}
	return true
}

func normalizeSemVer(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func parseVersionParts(v string) []int {
	s := normalizeSemVer(v)
	if s == "" {
		return nil
	}
	segs := strings.Split(s, ".")
	out := make([]int, 0, len(segs))
	for _, seg := range segs {
		n, err := strconv.Atoi(strings.TrimSpace(seg))
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}

// Status is the JSON-serializable updater state displayed in both Server Admin and Client UI.
type Status struct {
	Mode              string `json:"mode"`
	Source            string `json:"source"`
	Interval          string `json:"interval"`
	Repo              string `json:"repo"`
	OfflineDir        string `json:"offline_dir,omitempty"`
	OfflineSourcePath string `json:"offline_source_path,omitempty"`
	HasToken          bool   `json:"has_token,omitempty"`
	CurrentVersion    string `json:"current_version"`
	LatestVersion     string `json:"latest_version,omitempty"`
	HasUpdate         bool   `json:"has_update"`
	ReleaseName       string `json:"release_name,omitempty"`
	ReleaseURL        string `json:"release_url,omitempty"`
	ReleaseNotes      string `json:"release_notes,omitempty"`
	PublishedAt       string `json:"published_at,omitempty"`
	AssetName         string `json:"asset_name"`
	AssetSize         int64  `json:"asset_size,omitempty"`
	ExpectedSHA256    string `json:"expected_sha256,omitempty"`
	State             string `json:"state"`
	DownloadedBytes   int64  `json:"downloaded_bytes,omitempty"`
	TotalBytes        int64  `json:"total_bytes,omitempty"`
	DownloadPath      string `json:"download_path,omitempty"`
	Verified          bool   `json:"verified"`
	LastCheckedAt     string `json:"last_checked_at,omitempty"`
	LastError         string `json:"last_error,omitempty"`
}

// Options configures the LanDrive updater Manager (online GitHub Releases OR offline local/mounted directory).
type Options struct {
	CurrentVersion string
	AssetName      string // "LanDrive-Client-Setup.exe" or "LanDrive-Server-Setup.exe"
	DownloadDir    string
	Mode           string
	Source         string // "online" | "offline"
	OfflineDir     string
	Interval       string        // "daily" | "weekly" (default "daily")
	Repo           string        // Ignored; always locked to DefaultRepo
	Token          string        // Ignored; repo is public
	APIBaseURL     string        // Defaults to "https://api.github.com"; overridable in tests
	InitialDelay   time.Duration // Delay before first automatic check (default 15s)
	CheckInterval  time.Duration // Optional explicit duration override for tests; defaults to IntervalDuration(Interval)
	HTTPClient     *http.Client
	OnChange       func(Status)
	OnLog          func(level, msg string)
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt string    `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Assets      []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type offlineCandidate struct {
	dir      string
	filePath string
	fileName string
	version  string
	size     int64
	modTime  time.Time
	notes    string
}

type offlineReleaseMeta struct {
	Version string `json:"version"`
	Notes   string `json:"notes"`
}

// Manager handles periodic & on-demand online GitHub Releases checks or offline directory checks,
// always enforcing strict SHA-256 verification before staging/installing.
type Manager struct {
	mu             sync.RWMutex
	apiBaseURL     string
	downloadDir    string
	assetName      string
	initialDelay   time.Duration
	interval       time.Duration
	customInterval bool
	metaClient     *http.Client
	dlClient       *http.Client
	onChange       func(Status)
	onLog          func(level, msg string)

	assetAPIURL       string
	assetBrowserURL   string
	offlineSrcPath    string
	status            Status
	checking          bool
	downloading       bool
	downloadCancel    context.CancelFunc
	stopCh            chan struct{}
	stopOnce          sync.Once
	startOnce         sync.Once
	wakeupCh          chan struct{}
	resetTimerCh      chan struct{}
	lastNotifiedTag   string
	lastDownloadedTag string
}

func NewManager(opts Options) *Manager {
	curVer := strings.TrimSpace(opts.CurrentVersion)
	if curVer == "" {
		curVer = CurrentVersion
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	initDelay := opts.InitialDelay
	if initDelay <= 0 {
		initDelay = 15 * time.Second
	}
	normInterval := NormalizeInterval(opts.Interval)
	customInterval := opts.CheckInterval > 0
	intervalDur := opts.CheckInterval
	if intervalDur <= 0 {
		intervalDur = IntervalDuration(normInterval)
	}
	metaClient := opts.HTTPClient
	dlClient := opts.HTTPClient
	if metaClient == nil {
		metaClient = &http.Client{Timeout: 20 * time.Second}
		dlClient = &http.Client{Timeout: 15 * time.Minute}
	}
	mode := NormalizeMode(opts.Mode)
	source := NormalizeSource(opts.Source)
	offlineDir := strings.TrimSpace(opts.OfflineDir)

	return &Manager{
		apiBaseURL:     apiBase,
		downloadDir:    opts.DownloadDir,
		assetName:      opts.AssetName,
		initialDelay:   initDelay,
		interval:       intervalDur,
		customInterval: customInterval,
		metaClient:     metaClient,
		dlClient:       dlClient,
		onChange:       opts.OnChange,
		onLog:          opts.OnLog,
		stopCh:         make(chan struct{}),
		wakeupCh:       make(chan struct{}, 1),
		resetTimerCh:   make(chan struct{}, 1),
		status: Status{
			Mode:           mode,
			Source:         source,
			Interval:       normInterval,
			Repo:           DefaultRepo,
			OfflineDir:     offlineDir,
			CurrentVersion: curVer,
			AssetName:      opts.AssetName,
			State:          StateIdle,
		},
	}
}

func (m *Manager) logf(level, format string, args ...interface{}) {
	if m.onLog != nil {
		m.onLog(level, fmt.Sprintf(format, args...))
	}
}

func (m *Manager) emitChange() {
	if m.onChange != nil {
		st := m.Status()
		go m.onChange(st)
	}
}

// Status returns a thread-safe snapshot of the current update state.
func (m *Manager) Status() Status {
	m.mu.RLock()
	st := m.status
	m.mu.RUnlock()
	return st
}

// Start launches the background periodic update checker loop.
func (m *Manager) Start() {
	m.startOnce.Do(func() {
		go m.loop()
	})
}

// Stop terminates the background loop and cancels any active download/copy.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.mu.Lock()
		if m.downloadCancel != nil {
			m.downloadCancel()
		}
		m.mu.Unlock()
	})
}

// SetSettings updates mode/source/offlineDir/interval dynamically at runtime.
// Repo is always locked to DefaultRepo.
func (m *Manager) SetSettings(mode, source, offlineDir, interval string) {
	normMode := NormalizeMode(mode)
	normSource := NormalizeSource(source)
	normInterval := NormalizeInterval(interval)
	cleanDir := strings.TrimSpace(offlineDir)

	m.mu.Lock()
	prevMode := m.status.Mode
	prevSource := m.status.Source
	prevDir := m.status.OfflineDir
	prevInterval := m.status.Interval

	m.status.Mode = normMode
	m.status.Source = normSource
	m.status.Interval = normInterval
	m.status.Repo = DefaultRepo
	m.status.OfflineDir = cleanDir
	m.status.HasToken = false
	if !m.customInterval {
		m.interval = IntervalDuration(normInterval)
	}

	sourceChanged := prevSource != normSource || !strings.EqualFold(prevDir, cleanDir)
	intervalChanged := prevInterval != normInterval
	if sourceChanged {
		m.status.HasUpdate = false
		m.status.LatestVersion = ""
		m.status.State = StateIdle
		m.status.LastError = ""
		m.status.DownloadPath = ""
		m.status.OfflineSourcePath = ""
		m.status.ExpectedSHA256 = ""
		m.status.Verified = false
		m.status.ReleaseName = ""
		m.status.ReleaseURL = ""
		m.status.ReleaseNotes = ""
		m.status.PublishedAt = ""
		m.status.AssetSize = 0
		m.assetAPIURL = ""
		m.assetBrowserURL = ""
		m.offlineSrcPath = ""
		m.lastNotifiedTag = ""
	}
	shouldAutoDL := !sourceChanged && normMode == ModeAuto && m.status.HasUpdate && m.status.State == StateAvailable && m.status.ExpectedSHA256 != ""
	shouldWake := normMode != ModeOff && (prevMode == ModeOff || sourceChanged)
	shouldResetTimer := !shouldWake && intervalChanged
	m.mu.Unlock()

	m.emitChange()
	if shouldAutoDL {
		go func() { _ = m.DownloadUpdate() }()
	} else if shouldWake {
		select {
		case m.wakeupCh <- struct{}{}:
		default:
		}
	} else if shouldResetTimer {
		select {
		case m.resetTimerCh <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) currentInterval() time.Duration {
	m.mu.RLock()
	d := m.interval
	m.mu.RUnlock()
	if d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func resetTimerSafe(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func (m *Manager) loop() {
	timer := time.NewTimer(m.initialDelay)
	defer timer.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-m.wakeupCh:
			if m.Status().Mode != ModeOff {
				_, _ = m.CheckNow(context.Background())
			}
			resetTimerSafe(timer, m.currentInterval())
		case <-m.resetTimerCh:
			resetTimerSafe(timer, m.currentInterval())
		case <-timer.C:
			if m.Status().Mode != ModeOff {
				_, _ = m.CheckNow(context.Background())
			}
			timer.Reset(m.currentInterval())
		}
	}
}

func (m *Manager) newRequest(ctx context.Context, method, rawURL, accept string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LanDrive/"+m.status.CurrentVersion)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return req, nil
}

// CheckNow queries the configured update source (online GitHub Releases OR offline local/mounted directory).
func (m *Manager) CheckNow(ctx context.Context) (Status, error) {
	m.mu.Lock()
	if m.checking {
		st := m.status
		m.mu.Unlock()
		return st, nil
	}
	m.checking = true
	source := m.status.Source
	offlineDir := m.status.OfflineDir
	if m.status.State != StateDownloading && m.status.State != StateDownloaded {
		m.status.State = StateChecking
	}
	m.status.LastError = ""
	m.mu.Unlock()
	m.emitChange()

	defer func() {
		m.mu.Lock()
		m.checking = false
		m.mu.Unlock()
	}()

	if source == SourceOffline {
		return m.checkOffline(offlineDir)
	}
	return m.checkOnline(ctx)
}

func extractReleaseTagVersion(tag string) string {
	s := strings.TrimSpace(tag)
	low := strings.ToLower(s)
	for _, prefix := range []string{"client-v", "client-", "server-v", "server-"} {
		if strings.HasPrefix(low, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	return normalizeSemVer(s)
}

func (m *Manager) fetchComponentRelease(ctx context.Context) (*ghRelease, error) {
	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=15", m.apiBaseURL, DefaultRepo)
	req, err := m.newRequest(ctx, http.MethodGet, listURL, "application/vnd.github+json")
	if err == nil {
		resp, doErr := m.metaClient.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("连接 GitHub 失败: %w", doErr)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			resp.Body.Close()
			return nil, fmt.Errorf("GitHub API 拒绝访问 (HTTP %d)，请稍后重试", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusOK {
			var rels []ghRelease
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&rels)
			resp.Body.Close()
			if decErr == nil && len(rels) > 0 {
				var best *ghRelease
				var bestVer string
				for i := range rels {
					r := &rels[i]
					if r.Draft || r.Prerelease {
						continue
					}
					ver := extractReleaseTagVersion(r.TagName)
					if ver == "" || !isValidSemVerTag(ver) {
						continue
					}
					hasAsset := false
					for j := range r.Assets {
						if strings.EqualFold(r.Assets[j].Name, m.assetName) {
							hasAsset = true
							break
						}
					}
					if !hasAsset {
						continue
					}
					if best == nil || CompareVersions(ver, bestVer) > 0 {
						best = r
						bestVer = ver
					}
				}
				if best != nil {
					return best, nil
				}
			}
		} else {
			resp.Body.Close()
		}
	}

	// Fallback to /releases/latest (also supports single-release mock servers).
	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest", m.apiBaseURL, DefaultRepo)
	req2, err := m.newRequest(ctx, http.MethodGet, apiURL, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	resp2, err := m.metaClient.Do(req2)
	if err != nil {
		return nil, fmt.Errorf("连接 GitHub 失败: %w", err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode == http.StatusNotFound {
		return nil, errors.New("未找到已发布的 Release")
	}
	if resp2.StatusCode == http.StatusUnauthorized || resp2.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("GitHub API 拒绝访问 (HTTP %d)，请稍后重试", resp2.StatusCode)
	}
	if resp2.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API 返回异常状态 HTTP %d", resp2.StatusCode)
	}

	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp2.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("解析 GitHub Release JSON 失败: %w", err)
	}
	return &rel, nil
}

func (m *Manager) checkOnline(ctx context.Context) (Status, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	relPtr, err := m.fetchComponentRelease(ctx)
	if err != nil {
		return m.recordCheckError(err)
	}
	rel := *relPtr

	latestVer := extractReleaseTagVersion(rel.TagName)
	if latestVer == "" || !isValidSemVerTag(latestVer) {
		return m.recordCheckError(errors.New("GitHub Release 缺少有效版本号标签"))
	}

	var targetAsset *ghAsset
	var sumsAsset *ghAsset
	for i := range rel.Assets {
		a := &rel.Assets[i]
		if strings.EqualFold(a.Name, m.assetName) {
			targetAsset = a
		} else if strings.EqualFold(a.Name, "SHA256SUMS.txt") {
			sumsAsset = a
		}
	}

	m.mu.RLock()
	curVer := m.status.CurrentVersion
	m.mu.RUnlock()

	hasUpdate := CompareVersions(curVer, latestVer) < 0
	var expectedSHA string
	if hasUpdate {
		if sumsAsset == nil {
			return m.recordCheckError(errors.New("Release 缺少 SHA256SUMS.txt 校验文件，出于安全原因拒绝更新"))
		}
		expectedSHA = m.fetchExpectedSHA256(ctx, sumsAsset)
		if len(expectedSHA) != 64 {
			return m.recordCheckError(errors.New("Release 缺少有效 SHA256SUMS.txt 校验值，出于安全原因拒绝更新"))
		}
	}

	nowStr := time.Now().Format("2006-01-02 15:04:05")

	// Check if already downloaded & strictly SHA-256 verified on disk.
	var alreadyPath string
	alreadyVerified := false
	if hasUpdate && expectedSHA != "" && m.downloadDir != "" && targetAsset != nil {
		cand := filepath.Join(m.downloadDir, "v"+latestVer, m.assetName)
		if fi, sErr := os.Stat(cand); sErr == nil && fi.Size() > 0 {
			if ok, _ := VerifyFileSHA256(cand, expectedSHA); ok {
				alreadyPath = cand
				alreadyVerified = true
			}
		}
	}

	m.mu.Lock()
	m.status.LatestVersion = latestVer
	m.status.HasUpdate = hasUpdate
	m.status.ReleaseName = strings.TrimSpace(rel.Name)
	if m.status.ReleaseName == "" {
		m.status.ReleaseName = "LanDrive v" + latestVer
	}
	m.status.ReleaseURL = rel.HTMLURL
	m.status.ReleaseNotes = strings.TrimSpace(rel.Body)
	m.status.PublishedAt = rel.PublishedAt
	m.status.LastCheckedAt = nowStr
	m.status.LastError = ""
	m.status.ExpectedSHA256 = expectedSHA
	m.status.OfflineSourcePath = ""
	m.offlineSrcPath = ""
	if targetAsset != nil {
		m.status.AssetSize = targetAsset.Size
		m.assetAPIURL = targetAsset.URL
		m.assetBrowserURL = targetAsset.BrowserDownloadURL
	} else {
		m.status.AssetSize = 0
		m.assetAPIURL = ""
		m.assetBrowserURL = ""
	}

	triggerAutoDownload := false
	if !hasUpdate {
		m.status.State = StateUpToDate
		m.status.DownloadPath = ""
		m.status.Verified = false
	} else if alreadyPath != "" {
		m.status.State = StateDownloaded
		m.status.DownloadPath = alreadyPath
		m.status.Verified = alreadyVerified
		m.status.DownloadedBytes = m.status.AssetSize
		m.status.TotalBytes = m.status.AssetSize
	} else if !m.downloading {
		m.status.State = StateAvailable
		m.status.DownloadPath = ""
		m.status.Verified = false
		if m.status.Mode == ModeAuto && targetAsset != nil {
			triggerAutoDownload = true
		}
	}
	isNewDiscovery := hasUpdate && m.lastNotifiedTag != latestVer
	if isNewDiscovery {
		m.lastNotifiedTag = latestVer
	}
	snap := m.status
	m.mu.Unlock()

	if hasUpdate {
		if isNewDiscovery {
			m.logf("INFO", "发现 GitHub 新版本 v%s（当前 v%s），模式=%s", latestVer, snap.CurrentVersion, snap.Mode)
		}
	} else {
		m.logf("INFO", "检查更新完成：当前 v%s 已是最新版本（GitHub 最新 v%s）", snap.CurrentVersion, latestVer)
	}
	m.emitChange()

	if triggerAutoDownload {
		go func() { _ = m.DownloadUpdate() }()
	}
	return snap, nil
}

func (m *Manager) checkOffline(offlineDir string) (Status, error) {
	dir := strings.TrimSpace(offlineDir)
	if dir == "" {
		return m.recordCheckError(errors.New("请先指定离线安装包所在目录"))
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return m.recordCheckError(fmt.Errorf("无法访问离线更新目录 %s: %w", dir, err))
	}
	if !fi.IsDir() {
		return m.recordCheckError(fmt.Errorf("离线更新路径不是目录: %s", dir))
	}

	cand, err := discoverOfflineCandidate(dir, m.assetName)
	if err != nil {
		return m.recordCheckError(err)
	}
	if cand == nil {
		return m.recordCheckError(fmt.Errorf("在目录 %s 中未找到有效的 %s 离线安装包（或无法识别版本号）", dir, m.assetName))
	}

	m.mu.RLock()
	curVer := m.status.CurrentVersion
	m.mu.RUnlock()

	hasUpdate := CompareVersions(curVer, cand.version) < 0
	var expectedSHA string
	if sumsContent := readCaseInsensitiveFile(cand.dir, "SHA256SUMS.txt", 256*1024); sumsContent != "" {
		expectedSHA = ParseSHA256Sums(sumsContent, cand.fileName)
		if expectedSHA == "" && !strings.EqualFold(cand.fileName, m.assetName) {
			expectedSHA = ParseSHA256Sums(sumsContent, m.assetName)
		}
	}
	if hasUpdate && len(expectedSHA) != 64 {
		return m.recordCheckError(fmt.Errorf("离线更新目录 %s 缺少 SHA256SUMS.txt 或未包含 %s 的 SHA-256 校验值，出于安全原因拒绝更新", cand.dir, cand.fileName))
	}

	nowStr := time.Now().Format("2006-01-02 15:04:05")

	// Check if already copied & strictly SHA-256 verified into local downloadDir.
	var alreadyPath string
	alreadyVerified := false
	if hasUpdate && expectedSHA != "" && m.downloadDir != "" {
		staged := filepath.Join(m.downloadDir, "v"+cand.version, m.assetName)
		if sfi, sErr := os.Stat(staged); sErr == nil && sfi.Size() > 0 {
			if ok, _ := VerifyFileSHA256(staged, expectedSHA); ok {
				alreadyPath = staged
				alreadyVerified = true
			}
		}
	}

	m.mu.Lock()
	m.status.LatestVersion = cand.version
	m.status.HasUpdate = hasUpdate
	m.status.ReleaseName = "离线安装包 v" + cand.version
	m.status.ReleaseURL = ""
	m.status.ReleaseNotes = strings.TrimSpace(cand.notes)
	m.status.PublishedAt = cand.modTime.Format("2006-01-02 15:04:05")
	m.status.LastCheckedAt = nowStr
	m.status.LastError = ""
	m.status.ExpectedSHA256 = expectedSHA
	m.status.AssetSize = cand.size
	m.status.OfflineSourcePath = cand.filePath
	m.offlineSrcPath = cand.filePath
	m.assetAPIURL = ""
	m.assetBrowserURL = ""

	triggerAutoCopy := false
	if !hasUpdate {
		m.status.State = StateUpToDate
		m.status.DownloadPath = ""
		m.status.Verified = false
	} else if alreadyPath != "" {
		m.status.State = StateDownloaded
		m.status.DownloadPath = alreadyPath
		m.status.Verified = alreadyVerified
		m.status.DownloadedBytes = cand.size
		m.status.TotalBytes = cand.size
	} else if !m.downloading {
		m.status.State = StateAvailable
		m.status.DownloadPath = ""
		m.status.Verified = false
		if m.status.Mode == ModeAuto {
			triggerAutoCopy = true
		}
	}
	isNewDiscovery := hasUpdate && m.lastNotifiedTag != cand.version
	if isNewDiscovery {
		m.lastNotifiedTag = cand.version
	}
	snap := m.status
	m.mu.Unlock()

	if hasUpdate {
		if isNewDiscovery {
			m.logf("INFO", "在离线目录发现新版本 v%s（当前 v%s）：%s", cand.version, snap.CurrentVersion, cand.filePath)
		}
	} else {
		m.logf("INFO", "离线检查完成：当前 v%s 已是最新（离线包版本 v%s）", snap.CurrentVersion, cand.version)
	}
	m.emitChange()

	if triggerAutoCopy {
		go func() { _ = m.DownloadUpdate() }()
	}
	return snap, nil
}

func discoverOfflineCandidate(rootDir, assetName string) (*offlineCandidate, error) {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return nil, fmt.Errorf("读取离线更新目录失败: %w", err)
	}

	var best *offlineCandidate
	consider := func(c *offlineCandidate) {
		if c == nil || !isValidSemVerTag(c.version) {
			return
		}
		if best == nil {
			best = c
			return
		}
		cmp := CompareVersions(c.version, best.version)
		if cmp > 0 || (cmp == 0 && c.modTime.After(best.modTime)) {
			best = c
		}
	}

	// 1. Versioned subdirectories (e.g. v2.2.0\LanDrive-Client-Setup.exe)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dirName := strings.TrimSpace(e.Name())
		if !isValidSemVerTag(dirName) {
			continue
		}
		subDir := filepath.Join(rootDir, e.Name())
		dirVer := normalizeSemVer(dirName)
		subEntries, sErr := os.ReadDir(subDir)
		if sErr != nil {
			continue
		}
		if c := pickAssetFromEntries(subDir, subEntries, assetName, dirVer); c != nil {
			consider(c)
		}
	}

	// 2. Flat root directory (exact assetName or <stem>-v<X.Y.Z>.exe)
	if c := pickAssetFromEntries(rootDir, entries, assetName, ""); c != nil {
		consider(c)
	}

	if best != nil && best.notes == "" {
		best.notes = readOfflineNotes(best.dir)
	}
	return best, nil
}

func pickAssetFromEntries(dir string, entries []os.DirEntry, assetName, defaultVer string) *offlineCandidate {
	stem := strings.TrimSuffix(strings.ToLower(assetName), filepath.Ext(assetName))
	ext := strings.ToLower(filepath.Ext(assetName))
	var best *offlineCandidate

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		var ver string
		if low == strings.ToLower(assetName) {
			ver = defaultVer
		} else if suffixVer := extractFilenameVersion(low, stem, ext); suffixVer != "" {
			ver = suffixVer
		} else {
			continue
		}
		fullPath := filepath.Join(dir, name)
		fi, err := e.Info()
		if err != nil || fi.Size() <= 0 {
			continue
		}
		var notes string
		if ver == "" {
			ver, notes = detectFlatVersion(dir, fullPath)
		}
		if ver == "" || !isValidSemVerTag(ver) {
			continue
		}
		cand := &offlineCandidate{
			dir:      dir,
			filePath: fullPath,
			fileName: name,
			version:  normalizeSemVer(ver),
			size:     fi.Size(),
			modTime:  fi.ModTime(),
			notes:    notes,
		}
		if best == nil || CompareVersions(cand.version, best.version) > 0 ||
			(CompareVersions(cand.version, best.version) == 0 && cand.modTime.After(best.modTime)) {
			best = cand
		}
	}
	return best
}

func extractFilenameVersion(lowName, lowStem, lowExt string) string {
	if !strings.HasSuffix(lowName, lowExt) || !strings.HasPrefix(lowName, lowStem) {
		return ""
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(lowName, lowStem), lowExt)
	if len(mid) < 2 || (mid[0] != '-' && mid[0] != '_') {
		return ""
	}
	cand := mid[1:]
	if !isValidSemVerTag(cand) {
		return ""
	}
	return normalizeSemVer(cand)
}

func detectFlatVersion(dir, exePath string) (string, string) {
	// Priority 1: Component-specific version file (CLIENT_VERSION / SERVER_VERSION), then VERSION / version.txt
	baseLow := strings.ToLower(filepath.Base(exePath))
	candidates := make([]string, 0, 3)
	if strings.Contains(baseLow, "client") {
		candidates = append(candidates, "CLIENT_VERSION")
	} else if strings.Contains(baseLow, "server") {
		candidates = append(candidates, "SERVER_VERSION")
	}
	candidates = append(candidates, "VERSION", "version.txt")
	for _, vf := range candidates {
		if raw := readCaseInsensitiveFile(dir, vf, 4096); raw != "" {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(strings.TrimPrefix(line, "\xef\xbb\xbf"))
				if line == "" {
					continue
				}
				if isValidSemVerTag(line) {
					return normalizeSemVer(line), ""
				}
				break
			}
		}
	}
	// Priority 2: release.json
	if raw := readCaseInsensitiveFile(dir, "release.json", 64*1024); raw != "" {
		var meta offlineReleaseMeta
		if err := json.Unmarshal([]byte(raw), &meta); err == nil && isValidSemVerTag(meta.Version) {
			return normalizeSemVer(meta.Version), strings.TrimSpace(meta.Notes)
		}
	}
	// Priority 3: PE FileVersion embedded in installer executable
	if ver, err := readPEFileVersion(exePath); err == nil && isValidSemVerTag(ver) {
		return normalizeSemVer(ver), ""
	}
	return "", ""
}

func readOfflineNotes(dir string) string {
	if raw := readCaseInsensitiveFile(dir, "release.json", 64*1024); raw != "" {
		var meta offlineReleaseMeta
		if err := json.Unmarshal([]byte(raw), &meta); err == nil && strings.TrimSpace(meta.Notes) != "" {
			return strings.TrimSpace(meta.Notes)
		}
	}
	for _, nf := range []string{"RELEASE_NOTES.md", "CHANGELOG.txt", "notes.txt"} {
		if raw := readCaseInsensitiveFile(dir, nf, 16*1024); raw != "" {
			return strings.TrimSpace(raw)
		}
	}
	return ""
}

func readCaseInsensitiveFile(dir, target string, maxBytes int64) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.EqualFold(e.Name(), target) {
			f, err := os.Open(filepath.Join(dir, e.Name()))
			if err != nil {
				return ""
			}
			defer f.Close()
			raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
			if err != nil {
				return ""
			}
			return strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
		}
	}
	return ""
}

func (m *Manager) recordCheckError(err error) (Status, error) {
	m.mu.Lock()
	if m.status.State != StateDownloading && m.status.State != StateDownloaded {
		m.status.State = StateError
	}
	m.status.LastCheckedAt = time.Now().Format("2006-01-02 15:04:05")
	m.status.LastError = err.Error()
	snap := m.status
	m.mu.Unlock()
	m.logf("WARN", "检查更新失败: %v", err)
	m.emitChange()
	return snap, err
}

func (m *Manager) fetchExpectedSHA256(ctx context.Context, asset *ghAsset) string {
	dlURL := asset.BrowserDownloadURL
	if dlURL == "" {
		return ""
	}
	req, err := m.newRequest(ctx, http.MethodGet, dlURL, "")
	if err != nil {
		return ""
	}
	resp, err := m.metaClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return ""
	}
	return ParseSHA256Sums(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), m.assetName)
}

// ParseSHA256Sums extracts the hex SHA-256 checksum for targetFile from a SHA256SUMS.txt payload.
func ParseSHA256Sums(content, targetFile string) string {
	content = strings.TrimPrefix(content, "\xef\xbb\xbf")
	want := strings.ToLower(strings.TrimSpace(targetFile))
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.ToLower(strings.TrimLeft(strings.TrimSpace(fields[1]), "*./\\"))
		if len(hash) == 64 && filepath.Base(strings.ReplaceAll(name, `\`, "/")) == want {
			return hash
		}
	}
	return ""
}

// VerifyFileSHA256 returns true if filePath matches expectedHex (case-insensitive).
func VerifyFileSHA256(filePath, expectedHex string) (bool, string) {
	if len(strings.TrimSpace(expectedHex)) != 64 {
		return false, ""
	}
	f, err := os.Open(filePath)
	if err != nil {
		return false, ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, ""
	}
	actual := hex.EncodeToString(h.Sum(nil))
	return strings.EqualFold(actual, strings.TrimSpace(expectedHex)), actual
}

// DownloadUpdate downloads (online) or copies (offline) the latest release installer into DownloadDir
// and strictly verifies SHA-256 before moving it into place.
func (m *Manager) DownloadUpdate() error {
	m.mu.Lock()
	if m.downloading {
		m.mu.Unlock()
		return nil
	}
	if !m.status.HasUpdate || m.status.LatestVersion == "" {
		m.mu.Unlock()
		return errors.New("当前没有可获取的新版本")
	}
	if m.downloadDir == "" {
		m.mu.Unlock()
		return errors.New("未配置更新缓存目录")
	}
	expectedSHA := strings.TrimSpace(m.status.ExpectedSHA256)
	if len(expectedSHA) != 64 {
		m.mu.Unlock()
		return errors.New("缺少预期 SHA-256 校验值，拒绝下载/拷贝更新包")
	}
	source := m.status.Source
	dlURL := m.assetBrowserURL
	offlineSrc := m.offlineSrcPath
	if source == SourceOffline {
		if offlineSrc == "" {
			m.mu.Unlock()
			return errors.New("未找到可用的离线安装包路径，请重新检查更新")
		}
	} else {
		if dlURL == "" {
			m.mu.Unlock()
			return fmt.Errorf("Release 中未找到安装包资源 %s", m.assetName)
		}
	}
	latestVer := m.status.LatestVersion
	totalSize := m.status.AssetSize

	ctx, cancel := context.WithCancel(context.Background())
	m.downloading = true
	m.downloadCancel = cancel
	m.status.State = StateDownloading
	m.status.DownloadedBytes = 0
	m.status.TotalBytes = totalSize
	m.status.LastError = ""
	m.mu.Unlock()

	actionLabel := "下载"
	if source == SourceOffline {
		actionLabel = "拷贝离线"
	}
	m.logf("INFO", "开始%s新版本 v%s 安装包 (%s)...", actionLabel, latestVer, m.assetName)
	m.emitChange()

	defer func() {
		cancel()
		m.mu.Lock()
		m.downloading = false
		m.downloadCancel = nil
		m.mu.Unlock()
	}()

	verDir := filepath.Join(m.downloadDir, "v"+latestVer)
	if err := os.MkdirAll(verDir, 0700); err != nil {
		return m.recordDownloadError(fmt.Errorf("创建更新目录失败: %w", err))
	}
	finalPath := filepath.Join(verDir, m.assetName)
	partPath := finalPath + ".part"
	_ = os.Remove(partPath)

	var reader io.ReadCloser
	if source == SourceOffline {
		f, err := os.Open(offlineSrc)
		if err != nil {
			return m.recordDownloadError(fmt.Errorf("打开离线安装包失败: %w", err))
		}
		if fi, sErr := f.Stat(); sErr == nil && fi.Size() > 0 {
			m.mu.Lock()
			m.status.TotalBytes = fi.Size()
			m.mu.Unlock()
		}
		reader = f
	} else {
		req, err := m.newRequest(ctx, http.MethodGet, dlURL, "")
		if err != nil {
			return m.recordDownloadError(err)
		}
		resp, err := m.dlClient.Do(req)
		if err != nil {
			return m.recordDownloadError(fmt.Errorf("下载更新包失败: %w", err))
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return m.recordDownloadError(fmt.Errorf("下载更新包失败 (HTTP %d)", resp.StatusCode))
		}
		if resp.ContentLength > 0 {
			m.mu.Lock()
			m.status.TotalBytes = resp.ContentLength
			m.mu.Unlock()
		}
		reader = resp.Body
	}
	defer reader.Close()

	out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return m.recordDownloadError(fmt.Errorf("创建本地临时安装包失败: %w", err))
	}

	hasher := sha256.New()
	buf := make([]byte, 128*1024)
	var written int64
	lastEmit := time.Now()

	for {
		select {
		case <-ctx.Done():
			_ = out.Close()
			_ = os.Remove(partPath)
			return m.recordDownloadError(ctx.Err())
		default:
		}
		nr, rErr := reader.Read(buf)
		if nr > 0 {
			nw, wErr := out.Write(buf[:nr])
			if wErr != nil {
				_ = out.Close()
				_ = os.Remove(partPath)
				return m.recordDownloadError(fmt.Errorf("写入本地安装包失败: %w", wErr))
			}
			_, _ = hasher.Write(buf[:nw])
			written += int64(nw)
			if time.Since(lastEmit) >= 250*time.Millisecond {
				m.mu.Lock()
				m.status.DownloadedBytes = written
				m.mu.Unlock()
				m.emitChange()
				lastEmit = time.Now()
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			_ = out.Close()
			_ = os.Remove(partPath)
			return m.recordDownloadError(fmt.Errorf("读取更新包中断: %w", rErr))
		}
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(partPath)
		return m.recordDownloadError(err)
	}
	_ = out.Close()

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, expectedSHA) {
		_ = os.Remove(partPath)
		return m.recordDownloadError(fmt.Errorf("安装包 SHA-256 校验失败（期望 %s，实际 %s），已自动丢弃", expectedSHA[:12], actualSHA[:12]))
	}

	_ = os.Remove(finalPath)
	if err := os.Rename(partPath, finalPath); err != nil {
		_ = os.Remove(partPath)
		return m.recordDownloadError(fmt.Errorf("保存更新安装包失败: %w", err))
	}

	m.mu.Lock()
	m.status.State = StateDownloaded
	m.status.DownloadedBytes = written
	if m.status.TotalBytes < written {
		m.status.TotalBytes = written
	}
	m.status.DownloadPath = finalPath
	m.status.Verified = true
	m.status.LastError = ""
	m.lastDownloadedTag = latestVer
	m.mu.Unlock()

	m.logf("INFO", "新版本 v%s 安装包已就绪并通过 SHA-256 校验：%s", latestVer, finalPath)
	m.emitChange()
	return nil
}

func (m *Manager) recordDownloadError(err error) error {
	m.mu.Lock()
	if m.status.HasUpdate {
		m.status.State = StateAvailable
	} else {
		m.status.State = StateError
	}
	m.status.LastError = err.Error()
	m.mu.Unlock()
	m.logf("WARN", "获取更新失败: %v", err)
	m.emitChange()
	return err
}

// VerifiedInstallerPath validates that the staged installer exists inside DownloadDir and strictly passes SHA-256 verification.
func (m *Manager) VerifiedInstallerPath() (string, error) {
	m.mu.RLock()
	p := m.status.DownloadPath
	expectedSHA := strings.TrimSpace(m.status.ExpectedSHA256)
	m.mu.RUnlock()

	if p == "" {
		return "", errors.New("尚未下载/拷贝更新安装包")
	}
	if len(expectedSHA) != 64 {
		return "", errors.New("缺少预期 SHA-256 校验值，拒绝启动安装程序")
	}
	absBase, err := filepath.Abs(m.downloadDir)
	if err != nil {
		return "", err
	}
	absPath, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(strings.ToLower(absPath), strings.ToLower(absBase)+string(os.PathSeparator)) {
		return "", errors.New("非法的更新包路径")
	}
	if _, err := os.Stat(absPath); err != nil {
		return "", fmt.Errorf("更新安装包文件不存在: %w", err)
	}
	if ok, actual := VerifyFileSHA256(absPath, expectedSHA); !ok {
		return "", fmt.Errorf("安装包完整性校验失败（实际 %s）", actual)
	}
	return absPath, nil
}
