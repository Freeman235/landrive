package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"gopkg.in/yaml.v3"
	"landrive/shared/updater"
)

// Config holds server configuration loaded from config.yaml.
type Config struct {
	mu                  sync.RWMutex `yaml:"-"`
	Path                string       `yaml:"-"`
	RPCListen           string       `yaml:"rpc_listen"`
	AdminListen         string       `yaml:"admin_listen"`
	AdminTLS            bool         `yaml:"admin_tls"`
	DataDir             string       `yaml:"data_dir"`
	DatabaseURL         string       `yaml:"database_url"`
	HeartbeatTimeoutSec int          `yaml:"heartbeat_timeout_sec"`
	SessionSecret       string       `yaml:"session_secret"`
	UpdateMode          string       `yaml:"update_mode,omitempty"`
	UpdateSource        string       `yaml:"update_source,omitempty"`
	UpdateOfflineDir    string       `yaml:"update_offline_dir,omitempty"`
	UpdateInterval      string       `yaml:"update_interval,omitempty"`
	UpdateRepo          string       `yaml:"update_repo,omitempty"`
}

// Default returns default production settings compliant with SPEC sections 3, 8, and 9.
func Default() *Config {
	return &Config{
		RPCListen:           "0.0.0.0:9443",
		AdminListen:         "127.0.0.1:8443",
		AdminTLS:            false,
		DataDir:             "./data",
		DatabaseURL:         "postgres://postgres:postgres@127.0.0.1:5432/landrive?sslmode=disable",
		HeartbeatTimeoutSec: 30,
		UpdateMode:          updater.ModeCheck,
		UpdateSource:        updater.SourceOnline,
		UpdateInterval:      updater.IntervalDaily,
		UpdateRepo:          updater.DefaultRepo,
	}
}

// Load reads config.yaml or writes a default configuration file if absent.
func Load(path string) (*Config, error) {
	cfg := Default()
	cfg.Path = path
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(filepath.Dir(path), 0755); mkErr == nil {
				_ = cfg.saveLocked()
			}
			return cfg, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	cfg.Path = path
	if cfg.RPCListen == "" {
		cfg.RPCListen = "0.0.0.0:9443"
	}
	if cfg.AdminListen == "" {
		cfg.AdminListen = "127.0.0.1:8443"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	if cfg.HeartbeatTimeoutSec <= 0 {
		cfg.HeartbeatTimeoutSec = 30
	}
	cfg.UpdateMode = updater.NormalizeMode(cfg.UpdateMode)
	cfg.UpdateSource = updater.NormalizeSource(cfg.UpdateSource)
	cfg.UpdateOfflineDir = strings.TrimSpace(cfg.UpdateOfflineDir)
	cfg.UpdateInterval = updater.NormalizeInterval(cfg.UpdateInterval)
	cfg.UpdateRepo = updater.DefaultRepo
	return cfg, nil
}

func (c *Config) saveLocked() error {
	if c.Path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0755); err != nil {
		return err
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmpPath := c.Path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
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

func (c *Config) GetUpdateConfig() (mode, source, offlineDir, interval string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	mode = updater.NormalizeMode(c.UpdateMode)
	source = updater.NormalizeSource(c.UpdateSource)
	offlineDir = strings.TrimSpace(c.UpdateOfflineDir)
	interval = updater.NormalizeInterval(c.UpdateInterval)
	return mode, source, offlineDir, interval
}

func (c *Config) SetUpdateConfig(mode, source, offlineDir, interval string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UpdateMode = updater.NormalizeMode(mode)
	c.UpdateSource = updater.NormalizeSource(source)
	c.UpdateOfflineDir = strings.TrimSpace(offlineDir)
	c.UpdateInterval = updater.NormalizeInterval(interval)
	c.UpdateRepo = updater.DefaultRepo
	return c.saveLocked()
}