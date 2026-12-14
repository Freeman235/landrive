package config

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config holds server configuration loaded from config.yaml.
type Config struct {
	RPCListen           string `yaml:"rpc_listen"`
	AdminListen         string `yaml:"admin_listen"`
	AdminTLS            bool   `yaml:"admin_tls"`
	DataDir             string `yaml:"data_dir"`
	DatabaseURL         string `yaml:"database_url"`
	HeartbeatTimeoutSec int    `yaml:"heartbeat_timeout_sec"`
	SessionSecret       string `yaml:"session_secret"`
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
	}
}

// Load reads config.yaml or writes a default configuration file if absent.
func Load(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(filepath.Dir(path), 0755); mkErr == nil {
				if out, mErr := yaml.Marshal(cfg); mErr == nil {
					_ = os.WriteFile(path, out, 0600)
				}
			}
			return cfg, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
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
	return cfg, nil
}
