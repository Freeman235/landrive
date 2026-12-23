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

const (
	CurrentVersion = "2.0.19"
	DefaultRepo    = "Freeman235/landrive"

	ModeAuto  = "auto"  // Automatically check and download new updates (SHA-256 verified)
	ModeCheck = "check" // Automatically check for updates and notify user without downloading
	ModeOff   = "off"   // Never auto-check (manual check button still works)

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

// NormalizeRepo ensures a valid "owner/repo" slug, falling back to DefaultRepo.
func NormalizeRepo(repo string) string {
	r := strings.TrimSpace(repo)
	r = strings.TrimPrefix(r, "https://github.com/")
	r = strings.TrimPrefix(r, "http://github.com/")
	r = strings.Trim(r, "/")
	parts := strings.Split(r, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return DefaultRepo
	}
	return strings.TrimSpace(parts[0]) + "/" + strings.TrimSpace(parts[1])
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

func parseVersionParts(v string) []int {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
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
	Mode            string `json:"mode"`
	Repo            string `json:"repo"`
	HasToken        bool   `json:"has_token"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	HasUpdate       bool   `json:"has_update"`
	ReleaseName     string `json:"release_name,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	ReleaseNotes    string `json:"release_notes,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	AssetName       string `json:"asset_name"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	ExpectedSHA256  string `json:"expected_sha256,omitempty"`
	State           string `json:"state"`
	DownloadedBytes int64  `json:"downloaded_bytes,omitempty"`
	TotalBytes      int64  `json:"total_bytes,omitempty"`
	DownloadPath    string `json:"download_path,omitempty"`
	Verified        bool   `json:"verified"`
	LastCheckedAt   string `json:"last_checked_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// Options configures a GitHub Releases updater Manager.
type Options struct {
	CurrentVersion string
	AssetName      string // "LanDrive-Client-Setup.exe" or "LanDrive-Server-Setup.exe"
	DownloadDir    string
	Mode           string
	Repo           string
	Token          string
	APIBaseURL     string        // Defaults to "https://api.github.com"; overridable in tests
	InitialDelay   time.Duration // Delay before first automatic check (default 15s)
	CheckInterval  time.Duration // Periodic check interval (default 6h)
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

// Manager handles periodic & on-demand GitHub Release checks and SHA-256 verified downloads.
type Manager struct {
	mu           sync.RWMutex
	apiBaseURL   string
	downloadDir  string
	assetName    string
	initialDelay time.Duration
	interval     time.Duration
	metaClient   *http.Client
	dlClient     *http.Client
	onChange     func(Status)
	onLog        func(level, msg string)

	token             string
	assetAPIURL       string
	assetBrowserURL   string
	status            Status
	checking          bool
	downloading       bool
	downloadCancel    context.CancelFunc
	stopCh            chan struct{}
	stopOnce          sync.Once
	startOnce         sync.Once
	wakeupCh          chan struct{}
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
	interval := opts.CheckInterval
	if interval <= 0 {
		interval = 30 * time.Minute
	}
	metaClient := opts.HTTPClient
	dlClient := opts.HTTPClient
	if metaClient == nil {
		metaClient = &http.Client{Timeout: 20 * time.Second}
		dlClient = &http.Client{Timeout: 15 * time.Minute}
	}
	mode := NormalizeMode(opts.Mode)
	repo := NormalizeRepo(opts.Repo)

	return &Manager{
		apiBaseURL:   apiBase,
		downloadDir:  opts.DownloadDir,
		assetName:    opts.AssetName,
		initialDelay: initDelay,
		interval:     interval,
		metaClient:   metaClient,
		dlClient:     dlClient,
		onChange:     opts.OnChange,
		onLog:        opts.OnLog,
		token:        strings.TrimSpace(opts.Token),
		stopCh:       make(chan struct{}),
		wakeupCh:     make(chan struct{}, 1),
		status: Status{
			Mode:           mode,
			Repo:           repo,
			HasToken:       strings.TrimSpace(opts.Token) != "",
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

// Stop terminates the background loop and cancels any active download.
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

// SetSettings updates mode/repo/token dynamically at runtime.
func (m *Manager) SetSettings(mode, repo, token string, hasNewToken bool, clearToken bool) {
	normMode := NormalizeMode(mode)
	normRepo := NormalizeRepo(repo)

	m.mu.Lock()
	prevMode := m.status.Mode
	prevRepo := m.status.Repo
	m.status.Mode = normMode
	m.status.Repo = normRepo
	if clearToken {
		m.token = ""
		m.status.HasToken = false
	} else if hasNewToken && strings.TrimSpace(token) != "" {
		m.token = strings.TrimSpace(token)
		m.status.HasToken = true
	}
	if prevRepo != normRepo {
		m.status.HasUpdate = false
		m.status.LatestVersion = ""
		m.status.State = StateIdle
		m.status.LastError = ""
		m.status.DownloadPath = ""
		m.status.Verified = false
	}
	shouldAutoDL := normMode == ModeAuto && m.status.HasUpdate && m.status.State == StateAvailable
	shouldWake := normMode != ModeOff && (prevMode == ModeOff || prevRepo != normRepo)
	m.mu.Unlock()

	m.emitChange()
	if shouldAutoDL {
		go func() { _ = m.DownloadUpdate() }()
	} else if shouldWake {
		select {
		case m.wakeupCh <- struct{}{}:
		default:
		}
	}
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
			timer.Reset(m.interval)
		case <-timer.C:
			if m.Status().Mode != ModeOff {
				_, _ = m.CheckNow(context.Background())
			}
			timer.Reset(m.interval)
		}
	}
}

func (m *Manager) newRequest(ctx context.Context, method, rawURL, accept, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LanDrive/"+m.status.CurrentVersion)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

// CheckNow queries GitHub Releases immediately regardless of Mode (manual check always works).
func (m *Manager) CheckNow(ctx context.Context) (Status, error) {
	m.mu.Lock()
	if m.checking {
		st := m.status
		m.mu.Unlock()
		return st, nil
	}
	m.checking = true
	repo := m.status.Repo
	token := m.token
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

	if ctx == nil {
		ctx = context.Background()
	}
	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest", m.apiBaseURL, repo)
	req, err := m.newRequest(ctx, http.MethodGet, apiURL, "application/vnd.github+json", token)
	if err != nil {
		return m.recordCheckError(err)
	}
	resp, err := m.metaClient.Do(req)
	if err != nil {
		return m.recordCheckError(fmt.Errorf("连接 GitHub 失败: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		hint := "未找到已发布的 Release"
		if token == "" {
			hint = "未找到 Release（若仓库为私有，请填写 GitHub Token）"
		}
		return m.recordCheckError(errors.New(hint))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return m.recordCheckError(fmt.Errorf("GitHub API 拒绝访问 (HTTP %d)，请检查 Token 或稍后重试", resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		return m.recordCheckError(fmt.Errorf("GitHub API 返回异常状态 HTTP %d", resp.StatusCode))
	}

	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return m.recordCheckError(fmt.Errorf("解析 GitHub Release JSON 失败: %w", err))
	}

	latestVer := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v"), "V")
	if latestVer == "" {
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

	hasUpdate := CompareVersions(m.status.CurrentVersion, latestVer) < 0
	var expectedSHA string
	if hasUpdate && sumsAsset != nil {
		expectedSHA = m.fetchExpectedSHA256(ctx, sumsAsset, token)
	}

	nowStr := time.Now().Format("2006-01-02 15:04:05")

	// Check if already downloaded & verified on disk.
	var alreadyPath string
	alreadyVerified := false
	if hasUpdate && m.downloadDir != "" && targetAsset != nil {
		cand := filepath.Join(m.downloadDir, "v"+latestVer, targetAsset.Name)
		if fi, sErr := os.Stat(cand); sErr == nil && fi.Size() > 0 {
			if expectedSHA != "" {
				if ok, _ := VerifyFileSHA256(cand, expectedSHA); ok {
					alreadyPath = cand
					alreadyVerified = true
				}
			} else if targetAsset.Size == 0 || fi.Size() == targetAsset.Size {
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

func (m *Manager) recordCheckError(err error) (Status, error) {
	m.mu.Lock()
	if m.status.State != StateDownloading && m.status.State != StateDownloaded {
		m.status.State = StateError
	}
	m.status.LastCheckedAt = time.Now().Format("2006-01-02 15:04:05")
	m.status.LastError = err.Error()
	snap := m.status
	m.mu.Unlock()
	m.logf("WARN", "检查 GitHub 更新失败: %v", err)
	m.emitChange()
	return snap, err
}

func (m *Manager) fetchExpectedSHA256(ctx context.Context, asset *ghAsset, token string) string {
	dlURL := asset.BrowserDownloadURL
	accept := ""
	if token != "" && asset.URL != "" {
		dlURL = asset.URL
		accept = "application/octet-stream"
	}
	if dlURL == "" {
		return ""
	}
	req, err := m.newRequest(ctx, http.MethodGet, dlURL, accept, token)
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
	return ParseSHA256Sums(string(raw), m.assetName)
}

// ParseSHA256Sums extracts the hex SHA-256 checksum for targetFile from a SHA256SUMS.txt payload.
func ParseSHA256Sums(content, targetFile string) string {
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

// DownloadUpdate downloads the latest release installer into DownloadDir and verifies SHA-256.
func (m *Manager) DownloadUpdate() error {
	m.mu.Lock()
	if m.downloading {
		m.mu.Unlock()
		return nil
	}
	if !m.status.HasUpdate || m.status.LatestVersion == "" {
		m.mu.Unlock()
		return errors.New("当前没有可下载的新版本")
	}
	if m.downloadDir == "" {
		m.mu.Unlock()
		return errors.New("未配置更新下载目录")
	}
	token := m.token
	dlURL := m.assetBrowserURL
	accept := ""
	if token != "" && m.assetAPIURL != "" {
		dlURL = m.assetAPIURL
		accept = "application/octet-stream"
	}
	if dlURL == "" {
		m.mu.Unlock()
		return fmt.Errorf("Release 中未找到安装包资源 %s", m.assetName)
	}
	latestVer := m.status.LatestVersion
	expectedSHA := m.status.ExpectedSHA256
	totalSize := m.status.AssetSize

	ctx, cancel := context.WithCancel(context.Background())
	m.downloading = true
	m.downloadCancel = cancel
	m.status.State = StateDownloading
	m.status.DownloadedBytes = 0
	m.status.TotalBytes = totalSize
	m.status.LastError = ""
	m.mu.Unlock()

	m.logf("INFO", "开始下载新版本 v%s 安装包 (%s)...", latestVer, m.assetName)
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

	req, err := m.newRequest(ctx, http.MethodGet, dlURL, accept, token)
	if err != nil {
		return m.recordDownloadError(err)
	}
	resp, err := m.dlClient.Do(req)
	if err != nil {
		return m.recordDownloadError(fmt.Errorf("下载更新包失败: %w", err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return m.recordDownloadError(fmt.Errorf("下载更新包失败 (HTTP %d)", resp.StatusCode))
	}
	if resp.ContentLength > 0 {
		m.mu.Lock()
		m.status.TotalBytes = resp.ContentLength
		m.mu.Unlock()
	}

	out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return m.recordDownloadError(fmt.Errorf("创建本地临时安装包失败: %w", err))
	}

	hasher := sha256.New()
	buf := make([]byte, 128*1024)
	var written int64
	lastEmit := time.Now()

	for {
		nr, rErr := resp.Body.Read(buf)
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
			return m.recordDownloadError(fmt.Errorf("下载中断: %w", rErr))
		}
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(partPath)
		return m.recordDownloadError(err)
	}
	_ = out.Close()

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(actualSHA, expectedSHA) {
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

	m.logf("INFO", "新版本 v%s 安装包已下载并校验通过：%s", latestVer, finalPath)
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
	m.logf("WARN", "下载更新失败: %v", err)
	m.emitChange()
	return err
}

// VerifiedInstallerPath validates that the downloaded installer exists inside DownloadDir and passes SHA-256 verification.
func (m *Manager) VerifiedInstallerPath() (string, error) {
	m.mu.RLock()
	p := m.status.DownloadPath
	expectedSHA := m.status.ExpectedSHA256
	m.mu.RUnlock()

	if p == "" {
		return "", errors.New("尚未下载更新安装包")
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
	if expectedSHA != "" {
		if ok, actual := VerifyFileSHA256(absPath, expectedSHA); !ok {
			return "", fmt.Errorf("安装包完整性校验失败（实际 %s）", actual)
		}
	}
	return absPath, nil
}