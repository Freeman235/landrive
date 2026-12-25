//go:build windows

package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"gopkg.in/yaml.v3"
	"landrive/shared/updater"
)

const (
	cryptprotectUIForbidden  = 0x1
	cryptprotectLocalMachine = 0x4
	machineSecretPrefix      = "m:"
	autoRunRegPath           = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoRunValueName         = "LanDriveClient"
	autoRunElevatedTaskName  = "LanDriveClientElevated"

	ProtoLanDrive = "landrive"
	ProtoSMB      = "smb"
	ProtoSFTP     = "sftp"
	ProtoWebDAV   = "webdav"
)

var (
	modCrypt32             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// SMBShareMount describes one NAS SMB share (or a subdirectory inside a share) included in a unified or single SMB drive.
type SMBShareMount struct {
	ShareName string `yaml:"share_name" json:"share_name"`
	SubPath   string `yaml:"sub_path,omitempty" json:"sub_path,omitempty"`
	Alias     string `yaml:"alias,omitempty" json:"alias,omitempty"`
}

// DriveConfig defines a single mountable virtual drive of any supported protocol.
type DriveConfig struct {
	ID                  string          `yaml:"id" json:"id"`
	Name                string          `yaml:"name" json:"name"`
	Protocol            string          `yaml:"protocol" json:"protocol"` // landrive | smb | sftp | webdav
	DriveLetter         string          `yaml:"drive_letter" json:"drive_letter"`
	AutoMount           bool            `yaml:"auto_mount" json:"auto_mount"`
	ReadOnly            bool            `yaml:"read_only,omitempty" json:"read_only,omitempty"`
	MountMode           string          `yaml:"mount_mode,omitempty" json:"mount_mode,omitempty"` // "" (follow global) | "network" | "local"
	Order               int             `yaml:"order" json:"order"`

	// Common connection fields
	Host                string          `yaml:"host,omitempty" json:"host,omitempty"`
	Port                int             `yaml:"port,omitempty" json:"port,omitempty"`
	Username            string          `yaml:"username,omitempty" json:"username,omitempty"`
	EncryptedPassword   string          `yaml:"encrypted_password,omitempty" json:"-"`
	HasPassword         bool            `yaml:"-" json:"has_password"`
	RemotePath          string          `yaml:"remote_path,omitempty" json:"remote_path,omitempty"`

	// LanDrive specific
	ServerAddr          string          `yaml:"server_addr,omitempty" json:"server_addr,omitempty"`
	ShareName           string          `yaml:"share_name,omitempty" json:"share_name,omitempty"`

	// SMB / Samba multi-share aggregation specific
	Domain              string          `yaml:"domain,omitempty" json:"domain,omitempty"`
	SMBShares           []SMBShareMount `yaml:"smb_shares,omitempty" json:"smb_shares,omitempty"`
	SingleShareRoot     bool            `yaml:"single_share_root,omitempty" json:"single_share_root,omitempty"`
	UseNativeUNC        bool            `yaml:"use_native_unc,omitempty" json:"use_native_unc"`

	// SFTP specific
	PrivateKeyPath      string          `yaml:"private_key_path,omitempty" json:"private_key_path,omitempty"`
	EncryptedPassphrase string          `yaml:"encrypted_passphrase,omitempty" json:"-"`
	HasPassphrase       bool            `yaml:"-" json:"has_passphrase"`

	// WebDAV specific
	BaseURL             string          `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	InsecureSkipVerify  bool            `yaml:"insecure_skip_verify,omitempty" json:"insecure_skip_verify,omitempty"`
}

// ClientConfig stores multi-drive configs, global preferences, DPAPI secrets, and TOFU fingerprints.
type ClientConfig struct {
	mu                  sync.RWMutex      `yaml:"-"`
	Path                string            `yaml:"-"`
	UseMachineDPAPI     bool              `yaml:"-"`
	Version             int               `yaml:"version,omitempty"`
	AutoStart           bool              `yaml:"auto_start"`
	MinimizeToTray      bool              `yaml:"minimize_to_tray"`
	FileInfoTimeoutMs   int               `yaml:"file_info_timeout_ms"`
	ReadAheadKB         int               `yaml:"read_ahead_kb"`
	CacheSizeMB         int               `yaml:"cache_size_mb"`
	DiskCacheMB         int               `yaml:"disk_cache_mb"`
	MountAsNetworkDrive bool              `yaml:"mount_as_network_drive"`
	AsyncUploadEnabled  bool              `yaml:"async_upload_enabled"`
	AutoRemountWatchdog  bool              `yaml:"auto_remount_watchdog"`
	PreferElevated       bool              `yaml:"prefer_elevated,omitempty"`
	UpdateMode           string            `yaml:"update_mode,omitempty"` // "auto" | "check" | "off"
	UpdateSource         string            `yaml:"update_source,omitempty"` // "online" | "offline"
	UpdateOfflineDir     string            `yaml:"update_offline_dir,omitempty"`
	UpdateInterval       string            `yaml:"update_interval,omitempty"` // "daily" | "weekly"
	UpdateRepo           string            `yaml:"update_repo,omitempty"`
	EncryptedGitHubToken string            `yaml:"encrypted_github_token,omitempty"`
	Drives               []*DriveConfig    `yaml:"drives,omitempty"`
	TrustedFingerprints map[string]string `yaml:"trusted_fingerprints"`

	// Legacy v1 single-drive fields retained strictly for seamless automatic migration.
	LegacyServerAddr        string `yaml:"server_addr,omitempty"`
	LegacyShareName         string `yaml:"share_name,omitempty"`
	LegacyUsername          string `yaml:"username,omitempty"`
	LegacyEncryptedPassword string `yaml:"encrypted_password,omitempty"`
	LegacyDriveLetter       string `yaml:"drive_letter,omitempty"`
	LegacyAutoMount         bool   `yaml:"auto_mount,omitempty"`
}

func DefaultConfigPath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		exe, _ := os.Executable()
		appData = filepath.Dir(exe)
	}
	return filepath.Join(appData, "LanDrive", "client.yaml")
}

// ServiceDataDir returns the machine-wide data directory used by the LanDrive-Client SYSTEM service.
func ServiceDataDir() string {
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "LanDriveClient")
}

// ServiceConfigPath returns %ProgramData%\LanDriveClient\client.yaml.
func ServiceConfigPath() string {
	return filepath.Join(ServiceDataDir(), "client.yaml")
}

// ServiceRuntimePath returns %ProgramData%\LanDriveClient\runtime.json.
func ServiceRuntimePath() string {
	return filepath.Join(ServiceDataDir(), "runtime.json")
}

func NewID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func Load(path string) (*ClientConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	cfg := &ClientConfig{
		Path:                path,
		Version:             6,
		AutoStart:           false,
		MinimizeToTray:      true,
		FileInfoTimeoutMs:   1500,
		ReadAheadKB:         256,
		CacheSizeMB:         128,
		DiskCacheMB:         1024,
		MountAsNetworkDrive: true,
		AsyncUploadEnabled:  true,
		AutoRemountWatchdog: true,
		UpdateMode:          updater.ModeCheck,
		UpdateSource:        updater.SourceOnline,
		UpdateInterval:      updater.IntervalDaily,
		UpdateRepo:          updater.DefaultRepo,
		Drives:              []*DriveConfig{},
		TrustedFingerprints: make(map[string]string),
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	cfg.Path = path
	if cfg.TrustedFingerprints == nil {
		cfg.TrustedFingerprints = make(map[string]string)
	}
	if cfg.FileInfoTimeoutMs < 0 || cfg.FileInfoTimeoutMs > 10000 {
		cfg.FileInfoTimeoutMs = 1500
	}
	if cfg.ReadAheadKB < 0 {
		cfg.ReadAheadKB = 256
	}
	if cfg.CacheSizeMB < 0 || cfg.CacheSizeMB > 2048 {
		cfg.CacheSizeMB = 128
	}
	if cfg.DiskCacheMB < 0 || cfg.DiskCacheMB > 20480 {
		cfg.DiskCacheMB = 1024
	}
	needsSave := false
	// Automatic upgrade from v2 -> v3 -> v4: enable 128MB RAM cache, 1GB SSD persistent cache, and 1500ms metadata timeout.
	if cfg.Version < 3 {
		if cfg.CacheSizeMB == 0 {
			cfg.CacheSizeMB = 128
		}
		if cfg.FileInfoTimeoutMs == 500 {
			cfg.FileInfoTimeoutMs = 1500
		}
		needsSave = true
	}
	if cfg.Version < 4 {
		if cfg.DiskCacheMB == 0 {
			cfg.DiskCacheMB = 1024
		}
		needsSave = true
	}
	if cfg.Version < 5 {
		cfg.MountAsNetworkDrive = true
		cfg.AsyncUploadEnabled = true
		needsSave = true
	}
	if cfg.Version < 6 {
		cfg.AutoRemountWatchdog = true
		cfg.Version = 6
		needsSave = true
	}

	// Automatic migration from v1 single-drive config to v2 multi-drive config.
	if len(cfg.Drives) == 0 && (cfg.LegacyServerAddr != "" || cfg.LegacyShareName != "") {
		name := cfg.LegacyShareName
		if name == "" {
			name = "LanDrive 共享盘"
		}
		drv := &DriveConfig{
			ID:                NewID(),
			Name:              name,
			Protocol:          ProtoLanDrive,
			DriveLetter:       NormalizeDriveLetter(cfg.LegacyDriveLetter),
			AutoMount:         cfg.LegacyAutoMount,
			Order:             0,
			ServerAddr:        cfg.LegacyServerAddr,
			ShareName:         cfg.LegacyShareName,
			Username:          cfg.LegacyUsername,
			EncryptedPassword: cfg.LegacyEncryptedPassword,
		}
		cfg.Drives = []*DriveConfig{drv}
		cfg.Version = 2
		cfg.LegacyServerAddr = ""
		cfg.LegacyShareName = ""
		cfg.LegacyUsername = ""
		cfg.LegacyEncryptedPassword = ""
		cfg.LegacyDriveLetter = ""
		cfg.LegacyAutoMount = false
		_ = cfg.Save()
	}

	for i, d := range cfg.Drives {
		if d.ID == "" {
			d.ID = NewID()
		}
		if d.Protocol == "" {
			d.Protocol = ProtoLanDrive
		}
		d.DriveLetter = NormalizeDriveLetter(d.DriveLetter)
		d.MountMode = NormalizeMountMode(d.MountMode)
		d.HasPassword = d.EncryptedPassword != ""
		d.HasPassphrase = d.EncryptedPassphrase != ""
		if d.Order == 0 && i > 0 {
			d.Order = i
		}
	}
	sort.SliceStable(cfg.Drives, func(i, j int) bool {
		return cfg.Drives[i].Order < cfg.Drives[j].Order
	})
	if needsSave {
		_ = cfg.Save()
	}
	return cfg, nil
}

func (c *ClientConfig) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.saveLocked()
}

func (c *ClientConfig) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(c.Path), 0700); err != nil {
		return err
	}
	c.Version = 6
	for i, d := range c.Drives {
		d.Order = i
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmpPath := c.Path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	fromPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(c.Path)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (c *ClientConfig) ListDrives() []DriveConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]DriveConfig, 0, len(c.Drives))
	for _, d := range c.Drives {
		cp := *d
		cp.HasPassword = d.EncryptedPassword != ""
		cp.HasPassphrase = d.EncryptedPassphrase != ""
		if len(d.SMBShares) > 0 {
			cp.SMBShares = append([]SMBShareMount(nil), d.SMBShares...)
		}
		out = append(out, cp)
	}
	return out
}

func (c *ClientConfig) GetDrive(id string) (*DriveConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, d := range c.Drives {
		if d.ID == id {
			cp := *d
			cp.HasPassword = d.EncryptedPassword != ""
			cp.HasPassphrase = d.EncryptedPassphrase != ""
			if len(d.SMBShares) > 0 {
				cp.SMBShares = append([]SMBShareMount(nil), d.SMBShares...)
			}
			return &cp, true
		}
	}
	return nil, false
}

// UpsertDrive creates or updates a drive entry, encrypting new plain passwords via DPAPI while preserving existing secrets if omitted.
func (c *ClientConfig) UpsertDrive(in DriveConfig, newPassword string, clearPassword bool, newPassphrase string, clearPassphrase bool) (*DriveConfig, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Protocol == "" {
		in.Protocol = ProtoLanDrive
	}
	in.DriveLetter = NormalizeDriveLetter(in.DriveLetter)
	in.MountMode = NormalizeMountMode(in.MountMode)
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = strings.ToUpper(in.Protocol) + " 磁盘"
	}

	var target *DriveConfig
	for _, d := range c.Drives {
		if in.ID != "" && d.ID == in.ID {
			target = d
		} else if strings.EqualFold(d.DriveLetter, in.DriveLetter) {
			return nil, fmt.Errorf("盘符 %s 已被磁盘「%s」占用，请选择其他盘符", in.DriveLetter, d.Name)
		}
	}
	if target == nil {
		if in.ID == "" {
			in.ID = NewID()
		}
		in.Order = len(c.Drives)
		target = &DriveConfig{}
		c.Drives = append(c.Drives, target)
	} else {
		in.Order = target.Order
		in.EncryptedPassword = target.EncryptedPassword
		in.EncryptedPassphrase = target.EncryptedPassphrase
	}

	if clearPassword {
		in.EncryptedPassword = ""
	} else if newPassword != "" {
		enc, err := c.encryptSecret(newPassword)
		if err != nil {
			return nil, err
		}
		in.EncryptedPassword = enc
	}

	if clearPassphrase {
		in.EncryptedPassphrase = ""
	} else if newPassphrase != "" {
		enc, err := c.encryptSecret(newPassphrase)
		if err != nil {
			return nil, err
		}
		in.EncryptedPassphrase = enc
	}

	in.HasPassword = in.EncryptedPassword != ""
	in.HasPassphrase = in.EncryptedPassphrase != ""
	*target = in
	if err := c.saveLocked(); err != nil {
		return nil, err
	}
	cp := *target
	return &cp, nil
}

func (c *ClientConfig) DeleteDrive(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, d := range c.Drives {
		if d.ID == id {
			c.Drives = append(c.Drives[:i], c.Drives[i+1:]...)
			return c.saveLocked()
		}
	}
	return nil
}

func (c *ClientConfig) MoveDrive(id string, delta int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := -1
	for i, d := range c.Drives {
		if d.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	next := idx + delta
	if next < 0 || next >= len(c.Drives) {
		return nil
	}
	c.Drives[idx], c.Drives[next] = c.Drives[next], c.Drives[idx]
	return c.saveLocked()
}

func (c *ClientConfig) SetDriveLetter(id, letter string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.Drives {
		if d.ID == id {
			d.DriveLetter = NormalizeDriveLetter(letter)
			return c.saveLocked()
		}
	}
	return nil
}

func (c *ClientConfig) SetDriveName(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.Drives {
		if d.ID == id {
			d.Name = name
			return c.saveLocked()
		}
	}
	return nil
}

func (c *ClientConfig) GetOptions() (autoStart, minimizeToTray bool, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, diskCacheMB int, mountAsNetwork, asyncUpload, autoRemountWatchdog bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AutoStart, c.MinimizeToTray, c.FileInfoTimeoutMs, c.ReadAheadKB, c.CacheSizeMB, c.DiskCacheMB, c.MountAsNetworkDrive, c.AsyncUploadEnabled, c.AutoRemountWatchdog
}

func (c *ClientConfig) UpdateOptions(autoStart, minimizeToTray bool, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, diskCacheMB int, mountAsNetwork, asyncUpload, autoRemountWatchdog bool) error {
	c.mu.Lock()
	c.AutoStart = autoStart
	c.MinimizeToTray = minimizeToTray
	if fileInfoTimeoutMs < 0 {
		fileInfoTimeoutMs = 0
	}
	if fileInfoTimeoutMs > 10000 {
		fileInfoTimeoutMs = 10000
	}
	c.FileInfoTimeoutMs = fileInfoTimeoutMs
	if readAheadKB < 0 {
		readAheadKB = 0
	}
	if readAheadKB > 2048 {
		readAheadKB = 2048
	}
	c.ReadAheadKB = readAheadKB
	if cacheSizeMB < 0 {
		cacheSizeMB = 0
	}
	if cacheSizeMB > 2048 {
		cacheSizeMB = 2048
	}
	c.CacheSizeMB = cacheSizeMB
	if diskCacheMB < 0 {
		diskCacheMB = 0
	}
	if diskCacheMB > 20480 {
		diskCacheMB = 20480
	}
	c.DiskCacheMB = diskCacheMB
	c.MountAsNetworkDrive = mountAsNetwork
	c.AsyncUploadEnabled = asyncUpload
	c.AutoRemountWatchdog = autoRemountWatchdog
	err := c.saveLocked()
	useMachine := c.UseMachineDPAPI
	c.mu.Unlock()
	if !useMachine {
		_ = SyncAutoStartRegistry(autoStart)
	}
	return err
}

func (c *ClientConfig) GetPreferElevated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.PreferElevated
}

func (c *ClientConfig) SetPreferElevated(prefer bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.PreferElevated = prefer
	return c.saveLocked()
}

func (c *ClientConfig) GetUpdateConfig() (mode, source, offlineDir, interval string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	mode = updater.NormalizeMode(c.UpdateMode)
	source = updater.NormalizeSource(c.UpdateSource)
	offlineDir = strings.TrimSpace(c.UpdateOfflineDir)
	interval = updater.NormalizeInterval(c.UpdateInterval)
	return mode, source, offlineDir, interval
}

func (c *ClientConfig) SetUpdateConfig(mode, source, offlineDir, interval string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UpdateMode = updater.NormalizeMode(mode)
	c.UpdateSource = updater.NormalizeSource(source)
	c.UpdateOfflineDir = strings.TrimSpace(offlineDir)
	c.UpdateInterval = updater.NormalizeInterval(interval)
	c.UpdateRepo = updater.DefaultRepo
	c.EncryptedGitHubToken = ""
	return c.saveLocked()
}

func (c *ClientConfig) GetTrustedFingerprint(serverAddr string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TrustedFingerprints[strings.ToLower(strings.TrimSpace(serverAddr))]
}

func (c *ClientConfig) SaveTrustedFingerprint(serverAddr, fpHex string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.TrustedFingerprints == nil {
		c.TrustedFingerprints = make(map[string]string)
	}
	c.TrustedFingerprints[strings.ToLower(strings.TrimSpace(serverAddr))] = NormalizeFingerprintHex(fpHex)
	return c.saveLocked()
}

func (c *ClientConfig) encryptSecret(plain string) (string, error) {
	if c.UseMachineDPAPI {
		return EncryptSecretMachine(plain)
	}
	return EncryptSecret(plain)
}

func EncryptSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := dpapiEncryptWithFlags([]byte(plain), cryptprotectUIForbidden)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(enc), nil
}

// EncryptSecretMachine protects a secret with Machine-scope DPAPI (CRYPTPROTECT_LOCAL_MACHINE) so
// the LanDrive-Client SYSTEM service can decrypt credentials stored in ACL-protected ProgramData.
func EncryptSecretMachine(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := dpapiEncryptWithFlags([]byte(plain), cryptprotectUIForbidden|cryptprotectLocalMachine)
	if err != nil {
		return "", err
	}
	return machineSecretPrefix + base64.StdEncoding.EncodeToString(enc), nil
}

func DecryptSecret(encStr string) string {
	if encStr == "" {
		return ""
	}
	s := strings.TrimPrefix(encStr, machineSecretPrefix)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	dec, err := dpapiDecrypt(raw)
	if err != nil {
		return ""
	}
	return string(dec)
}

// MigrationDrive holds a drive definition plus plaintext credentials decrypted in the user's desktop session
// strictly for one-time migration into the local SYSTEM service's machine-DPAPI configuration.
type MigrationDrive struct {
	Drive      DriveConfig `json:"drive"`
	Password   string      `json:"password,omitempty"`
	Passphrase string      `json:"passphrase,omitempty"`
}

// MigrationPayload transfers legacy %APPDATA%\LanDrive\client.yaml settings to the SYSTEM service once.
type MigrationPayload struct {
	AutoStart           bool              `json:"auto_start"`
	MinimizeToTray      bool              `json:"minimize_to_tray"`
	FileInfoTimeoutMs   int               `json:"file_info_timeout_ms"`
	ReadAheadKB         int               `json:"read_ahead_kb"`
	CacheSizeMB         int               `json:"cache_size_mb"`
	DiskCacheMB         int               `json:"disk_cache_mb"`
	MountAsNetworkDrive bool              `json:"mount_as_network_drive"`
	AsyncUploadEnabled  bool              `json:"async_upload_enabled"`
	AutoRemountWatchdog bool              `json:"auto_remount_watchdog"`
	UpdateMode          string            `json:"update_mode,omitempty"`
	UpdateSource        string            `json:"update_source,omitempty"`
	UpdateOfflineDir    string            `json:"update_offline_dir,omitempty"`
	UpdateInterval      string            `json:"update_interval,omitempty"`
	UpdateRepo          string            `json:"update_repo,omitempty"`
	TrustedFingerprints map[string]string `json:"trusted_fingerprints,omitempty"`
	Drives              []MigrationDrive  `json:"drives"`
}

// ExportMigrationPayload decrypts user-DPAPI credentials from this config for local one-time service migration.
func (c *ClientConfig) ExportMigrationPayload() *MigrationPayload {
	c.mu.RLock()
	defer c.mu.RUnlock()
	fps := make(map[string]string, len(c.TrustedFingerprints))
	for k, v := range c.TrustedFingerprints {
		fps[k] = v
	}
	drives := make([]MigrationDrive, 0, len(c.Drives))
	for _, d := range c.Drives {
		cp := *d
		if len(d.SMBShares) > 0 {
			cp.SMBShares = append([]SMBShareMount(nil), d.SMBShares...)
		}
		pwd := d.GetPassword()
		pass := d.GetPassphrase()
		cp.EncryptedPassword = ""
		cp.EncryptedPassphrase = ""
		drives = append(drives, MigrationDrive{
			Drive:      cp,
			Password:   pwd,
			Passphrase: pass,
		})
	}
	return &MigrationPayload{
		AutoStart:           c.AutoStart,
		MinimizeToTray:      c.MinimizeToTray,
		FileInfoTimeoutMs:   c.FileInfoTimeoutMs,
		ReadAheadKB:         c.ReadAheadKB,
		CacheSizeMB:         c.CacheSizeMB,
		DiskCacheMB:         c.DiskCacheMB,
		MountAsNetworkDrive: c.MountAsNetworkDrive,
		AsyncUploadEnabled:  c.AsyncUploadEnabled,
		AutoRemountWatchdog: c.AutoRemountWatchdog,
		UpdateMode:          updater.NormalizeMode(c.UpdateMode),
		UpdateSource:        updater.NormalizeSource(c.UpdateSource),
		UpdateOfflineDir:    strings.TrimSpace(c.UpdateOfflineDir),
		UpdateInterval:      updater.NormalizeInterval(c.UpdateInterval),
		UpdateRepo:          updater.DefaultRepo,
		TrustedFingerprints: fps,
		Drives:              drives,
	}
}

// ImportMigrationPayload imports legacy drives and options if this config currently has no drives.
func (c *ClientConfig) ImportMigrationPayload(p *MigrationPayload) (int, error) {
	if p == nil {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.Drives) > 0 {
		return 0, nil
	}
	c.AutoStart = p.AutoStart
	c.MinimizeToTray = p.MinimizeToTray
	if p.FileInfoTimeoutMs >= 0 && p.FileInfoTimeoutMs <= 10000 {
		c.FileInfoTimeoutMs = p.FileInfoTimeoutMs
	}
	if p.ReadAheadKB >= 0 && p.ReadAheadKB <= 2048 {
		c.ReadAheadKB = p.ReadAheadKB
	}
	if p.CacheSizeMB >= 0 && p.CacheSizeMB <= 2048 {
		c.CacheSizeMB = p.CacheSizeMB
	}
	if p.DiskCacheMB >= 0 && p.DiskCacheMB <= 20480 {
		c.DiskCacheMB = p.DiskCacheMB
	}
	c.MountAsNetworkDrive = p.MountAsNetworkDrive
	c.AsyncUploadEnabled = p.AsyncUploadEnabled
	c.AutoRemountWatchdog = p.AutoRemountWatchdog
	c.UpdateMode = updater.NormalizeMode(p.UpdateMode)
	c.UpdateSource = updater.NormalizeSource(p.UpdateSource)
	c.UpdateOfflineDir = strings.TrimSpace(p.UpdateOfflineDir)
	c.UpdateInterval = updater.NormalizeInterval(p.UpdateInterval)
	c.UpdateRepo = updater.DefaultRepo
	if c.TrustedFingerprints == nil {
		c.TrustedFingerprints = make(map[string]string)
	}
	for k, v := range p.TrustedFingerprints {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			c.TrustedFingerprints[strings.ToLower(strings.TrimSpace(k))] = NormalizeFingerprintHex(v)
		}
	}
	imported := 0
	for i, md := range p.Drives {
		d := md.Drive
		if d.ID == "" {
			d.ID = NewID()
		}
		d.DriveLetter = NormalizeDriveLetter(d.DriveLetter)
		d.MountMode = NormalizeMountMode(d.MountMode)
		d.Order = i
		if md.Password != "" {
			enc, err := c.encryptSecret(md.Password)
			if err != nil {
				return 0, err
			}
			d.EncryptedPassword = enc
		}
		if md.Passphrase != "" {
			enc, err := c.encryptSecret(md.Passphrase)
			if err != nil {
				return 0, err
			}
			d.EncryptedPassphrase = enc
		}
		d.HasPassword = d.EncryptedPassword != ""
		d.HasPassphrase = d.EncryptedPassphrase != ""
		dCopy := d
		c.Drives = append(c.Drives, &dCopy)
		imported++
	}
	if err := c.saveLocked(); err != nil {
		return 0, err
	}
	return imported, nil
}

// SyncTrayAutoStart updates HKCU\...\Run\LanDriveClient for the standard desktop tray in Service Mode.
func SyncTrayAutoStart(enable bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, autoRunRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enable {
		err = k.DeleteValue(autoRunValueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(autoRunValueName, `"`+exePath+`" --minimized`)
}

func (d *DriveConfig) GetPassword() string {
	return DecryptSecret(d.EncryptedPassword)
}

func (d *DriveConfig) GetPassphrase() string {
	return DecryptSecret(d.EncryptedPassphrase)
}

func isCurrentProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func currentWindowsUserID() string {
	user := strings.TrimSpace(os.Getenv("USERNAME"))
	domain := strings.TrimSpace(os.Getenv("USERDOMAIN"))
	if user == "" {
		return ""
	}
	if domain != "" {
		return domain + `\` + user
	}
	return user
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

// BuildElevatedAutoStartTaskXML generates a Windows Task Scheduler 1.2 XML definition that runs LanDrive
// silently elevated (--minimized --no-deelevate) on user logon without UAC prompts, on AC or battery,
// and with no 72-hour auto-termination timeout.
func BuildElevatedAutoStartTaskXML(exePath, userID string) string {
	userTag := ""
	if strings.TrimSpace(userID) != "" {
		userTag = "      <UserId>" + xmlEscape(strings.TrimSpace(userID)) + "</UserId>\r\n"
	}
	workDir := filepath.Dir(exePath)
	return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
		"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
		"  <RegistrationInfo>\r\n" +
		"    <Description>LanDrive Client Silent Elevated AutoStart (Mount Manager)</Description>\r\n" +
		"  </RegistrationInfo>\r\n" +
		"  <Triggers>\r\n" +
		"    <LogonTrigger>\r\n" +
		"      <Enabled>true</Enabled>\r\n" +
		userTag +
		"    </LogonTrigger>\r\n" +
		"  </Triggers>\r\n" +
		"  <Principals>\r\n" +
		"    <Principal id=\"Author\">\r\n" +
		userTag +
		"      <LogonType>InteractiveToken</LogonType>\r\n" +
		"      <RunLevel>HighestAvailable</RunLevel>\r\n" +
		"    </Principal>\r\n" +
		"  </Principals>\r\n" +
		"  <Settings>\r\n" +
		"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
		"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
		"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
		"    <AllowHardTerminate>false</AllowHardTerminate>\r\n" +
		"    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
		"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
		"    <IdleSettings>\r\n" +
		"      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n" +
		"      <RestartOnIdle>false</RestartOnIdle>\r\n" +
		"    </IdleSettings>\r\n" +
		"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
		"    <Enabled>true</Enabled>\r\n" +
		"    <Hidden>false</Hidden>\r\n" +
		"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
		"    <WakeToRun>false</WakeToRun>\r\n" +
		"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
		"    <Priority>7</Priority>\r\n" +
		"  </Settings>\r\n" +
		"  <Actions Context=\"Author\">\r\n" +
		"    <Exec>\r\n" +
		"      <Command>" + xmlEscape(exePath) + "</Command>\r\n" +
		"      <Arguments>--minimized --no-deelevate</Arguments>\r\n" +
		"      <WorkingDirectory>" + xmlEscape(workDir) + "</WorkingDirectory>\r\n" +
		"    </Exec>\r\n" +
		"  </Actions>\r\n" +
		"</Task>\r\n"
}

func encodeUTF16LEBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(u16)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[2+i*2:], v)
	}
	return buf
}

func schtasksExePath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "schtasks.exe")
}

func createElevatedAutoStartTask(exePath string) error {
	xmlStr := BuildElevatedAutoStartTaskXML(exePath, currentWindowsUserID())
	tmpFile, err := os.CreateTemp("", "landrive-task-*.xml")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.Write(encodeUTF16LEBOM(xmlStr)); err != nil {
		_ = tmpFile.Close()
		return err
	}
	_ = tmpFile.Close()

	cmd := exec.Command(schtasksExePath(), "/Create", "/TN", autoRunElevatedTaskName, "/XML", tmpPath, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks create failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func deleteElevatedAutoStartTask() {
	cmd := exec.Command(schtasksExePath(), "/Delete", "/TN", autoRunElevatedTaskName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func hasElevatedAutoStartTask() bool {
	cmd := exec.Command(schtasksExePath(), "/Query", "/TN", autoRunElevatedTaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func hasRegistryAutoStart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, autoRunRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(autoRunValueName)
	return err == nil && strings.TrimSpace(val) != ""
}

// GetAutoStartMode reports the active Windows autostart mechanism: "task_elevated", "registry", or "off".
func GetAutoStartMode() string {
	if hasElevatedAutoStartTask() {
		return "task_elevated"
	}
	if hasRegistryAutoStart() {
		return "registry"
	}
	return "off"
}

// SyncAutoStartForStandardMode removes any elevated Scheduled Task (must be called while still elevated
// if one exists) and configures standard HKCU\Run autostart according to enable.
func SyncAutoStartForStandardMode(enable bool) error {
	deleteElevatedAutoStartTask()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, autoRunRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enable {
		err = k.DeleteValue(autoRunValueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(autoRunValueName, `"`+exePath+`" --minimized`)
}

// SyncAutoStartRegistry updates Windows autostart cleanly without PowerShell.
// When elevated, it registers a logon Scheduled Task (RunLevel=HighestAvailable) so LanDrive starts silently
// elevated on boot with zero UAC prompt (enabling Mount Manager \\.\X: local drives automatically).
// When non-elevated, it uses HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
func SyncAutoStartRegistry(enable bool) error {
	deleteRegValue := func() error {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, autoRunRegPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		err = k.DeleteValue(autoRunValueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}

	if !enable {
		deleteElevatedAutoStartTask()
		return deleteRegValue()
	}

	exePath, err := os.Executable()
	if err != nil {
		return err
	}

	if isCurrentProcessElevated() {
		if err := createElevatedAutoStartTask(exePath); err == nil {
			_ = deleteRegValue()
			return nil
		}
		// Fallback to standard HKCU Run if Task Scheduler is unavailable/restricted.
	} else {
		deleteElevatedAutoStartTask()
	}

	k, _, err := registry.CreateKey(registry.CURRENT_USER, autoRunRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(autoRunValueName, `"`+exePath+`" --minimized`)
}

func NormalizeDriveLetter(d string) string {
	d = strings.ToUpper(strings.TrimSpace(d))
	if len(d) == 1 && d[0] >= 'D' && d[0] <= 'Z' {
		return d + ":"
	}
	if len(d) >= 2 && d[0] >= 'D' && d[0] <= 'Z' && d[1] == ':' {
		return d[:2]
	}
	return "Z:"
}

func NormalizeMountMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "network", "net":
		return "network"
	case "local", "disk":
		return "local"
	default:
		return ""
	}
}

func NormalizeFingerprintHex(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}

func dpapiEncryptWithFlags(plain []byte, flags uintptr) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	inBlob := dataBlob{
		cbData: uint32(len(plain)),
		pbData: &plain[0],
	}
	var outBlob dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0, 0, 0, 0,
		flags,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))

	src := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

func dpapiDecrypt(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, nil
	}
	inBlob := dataBlob{
		cbData: uint32(len(cipher)),
		pbData: &cipher[0],
	}
	var outBlob dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0, 0, 0, 0,
		cryptprotectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))

	src := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}
