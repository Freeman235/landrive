//go:build windows

package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"gopkg.in/yaml.v3"
)

const (
	cryptprotectUIForbidden = 0x1
	autoRunRegPath          = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoRunValueName        = "LanDriveClient"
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

// ClientConfig stores client connection preferences with DPAPI-encrypted password and TOFU fingerprints.
type ClientConfig struct {
	mu                  sync.RWMutex        `yaml:"-"`
	Path                string              `yaml:"-"`
	ServerAddr          string              `yaml:"server_addr"`
	ShareName           string              `yaml:"share_name"`
	Username            string              `yaml:"username"`
	EncryptedPassword   string              `yaml:"encrypted_password"`
	DriveLetter         string              `yaml:"drive_letter"`
	AutoMount           bool                `yaml:"auto_mount"`
	AutoStart           bool                `yaml:"auto_start"`
	TrustedFingerprints map[string]string   `yaml:"trusted_fingerprints"`
}

func DefaultConfigPath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		exe, _ := os.Executable()
		appData = filepath.Dir(exe)
	}
	return filepath.Join(appData, "LanDrive", "client.yaml")
}

func Load(path string) (*ClientConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	cfg := &ClientConfig{
		Path:                path,
		ServerAddr:          "127.0.0.1:9443",
		ShareName:           "public",
		Username:            "admin",
		DriveLetter:         "Z:",
		AutoMount:           false,
		AutoStart:           false,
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
	cfg.DriveLetter = NormalizeDriveLetter(cfg.DriveLetter)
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
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(c.Path, data, 0600)
}

func (c *ClientConfig) SetPassword(plain string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if plain == "" {
		c.EncryptedPassword = ""
		return nil
	}
	enc, err := dpapiEncrypt([]byte(plain))
	if err != nil {
		return err
	}
	c.EncryptedPassword = base64.StdEncoding.EncodeToString(enc)
	return nil
}

func (c *ClientConfig) GetPassword() string {
	c.mu.RLock()
	encStr := c.EncryptedPassword
	c.mu.RUnlock()
	if encStr == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(encStr)
	if err != nil {
		return ""
	}
	dec, err := dpapiDecrypt(raw)
	if err != nil {
		return ""
	}
	return string(dec)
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

// SyncAutoStartRegistry updates HKCU\Software\Microsoft\Windows\CurrentVersion\Run cleanly without PowerShell.
func SyncAutoStartRegistry(enable bool) error {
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
	return k.SetStringValue(autoRunValueName, `"`+exePath+`"`)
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

func NormalizeFingerprintHex(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}

func dpapiEncrypt(plain []byte) ([]byte, error) {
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
		0,
		0,
		0,
		0,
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
		0,
		0,
		0,
		0,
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
