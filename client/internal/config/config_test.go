//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertDriveDuplicateLetterAndAtomicSave(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "client.yaml")
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	d1, err := cfg.UpsertDrive(DriveConfig{
		Name:        "NAS-1",
		Protocol:    ProtoSMB,
		Host:        "192.168.5.10",
		DriveLetter: "Y:",
	}, "", false, "", false)
	if err != nil {
		t.Fatalf("UpsertDrive d1 failed: %v", err)
	}

	// Updating same drive with same letter should succeed.
	if _, err := cfg.UpsertDrive(DriveConfig{
		ID:          d1.ID,
		Name:        "NAS-1-Renamed",
		Protocol:    ProtoSMB,
		Host:        "192.168.5.10",
		DriveLetter: "Y:",
	}, "", false, "", false); err != nil {
		t.Fatalf("UpsertDrive update d1 failed: %v", err)
	}

	// Adding a second drive with the same letter Y: must be rejected.
	if _, err := cfg.UpsertDrive(DriveConfig{
		Name:        "NAS-2",
		Protocol:    ProtoSMB,
		Host:        "192.168.5.11",
		DriveLetter: "y",
	}, "", false, "", false); err == nil {
		t.Fatal("expected duplicate drive letter error, got nil")
	}

	// Reload from disk to verify atomic MoveFileEx write persisted cleanly.
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("reload Load failed: %v", err)
	}
	drives := reloaded.ListDrives()
	if len(drives) != 1 || drives[0].Name != "NAS-1-Renamed" || drives[0].DriveLetter != "Y:" {
		t.Fatalf("unexpected reloaded drives: %+v", drives)
	}
}

func TestUpdateConfigPersistenceOnlineAndOffline(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "client.yaml")
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	mode, source, offlineDir, interval := cfg.GetUpdateConfig()
	if mode != "check" || source != "online" || offlineDir != "" || interval != "daily" {
		t.Fatalf("unexpected default update config: mode=%q source=%q offlineDir=%q interval=%q", mode, source, offlineDir, interval)
	}
	if err := cfg.SetUpdateConfig("auto", "offline", `Z:\LanDrive-Updates`, "weekly"); err != nil {
		t.Fatalf("SetUpdateConfig failed: %v", err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	mode, source, offlineDir, interval = reloaded.GetUpdateConfig()
	if mode != "auto" || source != "offline" || offlineDir != `Z:\LanDrive-Updates` || interval != "weekly" {
		t.Fatalf("reloaded update config mismatch: mode=%q source=%q offlineDir=%q interval=%q", mode, source, offlineDir, interval)
	}
	if err := reloaded.SetUpdateConfig("off", "online", "", "daily"); err != nil {
		t.Fatalf("reset to online failed: %v", err)
	}
	mode, source, offlineDir, interval = reloaded.GetUpdateConfig()
	if mode != "off" || source != "online" || offlineDir != "" || interval != "daily" {
		t.Fatalf("expected off/online/empty/daily, got mode=%q source=%q offlineDir=%q interval=%q", mode, source, offlineDir, interval)
	}
}
func TestBuildElevatedAutoStartTaskXML(t *testing.T) {
	xml := BuildElevatedAutoStartTaskXML(`C:\Program Files\LanDrive\landrive-client.exe`, `PC\Alice`)
	checks := []string{
		"<RunLevel>HighestAvailable</RunLevel>",
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		"<Arguments>--minimized --no-deelevate</Arguments>",
		`<Command>C:\Program Files\LanDrive\landrive-client.exe</Command>`,
		`<UserId>PC\Alice</UserId>`,
	}
	for _, want := range checks {
		if !strings.Contains(xml, want) {
			t.Fatalf("expected task XML to contain %q, got:\n%s", want, xml)
		}
	}
}

func TestMachineDPAPIAndLegacyMigrationPayload(t *testing.T) {
	tmp := t.TempDir()
	legacyCfg, err := Load(filepath.Join(tmp, "legacy.yaml"))
	if err != nil {
		t.Fatalf("load legacy: %v", err)
	}
	_, err = legacyCfg.UpsertDrive(DriveConfig{
		Name:        "NAS",
		Protocol:    ProtoSMB,
		DriveLetter: "Z:",
		Host:        "192.168.5.173",
		Username:    "loffee",
		MountMode:   "local",
	}, "s3cr3t-pass", false, "", false)
	if err != nil {
		t.Fatalf("upsert legacy drive: %v", err)
	}

	payload := legacyCfg.ExportMigrationPayload()
	if len(payload.Drives) != 1 || payload.Drives[0].Password != "s3cr3t-pass" {
		t.Fatalf("expected decrypted migration password, got %+v", payload.Drives)
	}

	svcCfg, err := Load(filepath.Join(tmp, "service.yaml"))
	if err != nil {
		t.Fatalf("load service cfg: %v", err)
	}
	svcCfg.UseMachineDPAPI = true
	n, err := svcCfg.ImportMigrationPayload(payload)
	if err != nil || n != 1 {
		t.Fatalf("import migration failed: n=%d err=%v", n, err)
	}

	reloaded, err := Load(filepath.Join(tmp, "service.yaml"))
	if err != nil {
		t.Fatalf("reload service cfg: %v", err)
	}
	drives := reloaded.ListDrives()
	if len(drives) != 1 {
		t.Fatalf("expected 1 migrated drive, got %d", len(drives))
	}
	if !strings.HasPrefix(drives[0].EncryptedPassword, machineSecretPrefix) {
		t.Fatalf("expected machine DPAPI prefix %q, got %q", machineSecretPrefix, drives[0].EncryptedPassword)
	}
	if got := drives[0].GetPassword(); got != "s3cr3t-pass" {
		t.Fatalf("expected decrypted machine password 's3cr3t-pass', got %q", got)
	}
}

func TestUseNativeUNCDefaultAndRoundTrip(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "legacy_smb.yaml")
	legacyYAML := `version: 6
drives:
  - id: smb-legacy-1
    name: LegacyNAS
    protocol: smb
    drive_letter: "Y:"
    host: 192.168.5.173
    port: 445
    username: alice
`
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0600); err != nil {
		t.Fatalf("write legacy yaml: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load legacy yaml: %v", err)
	}
	drives := cfg.ListDrives()
	if len(drives) != 1 || drives[0].UseNativeUNC {
		t.Fatalf("expected legacy UseNativeUNC default false, got %+v", drives)
	}

	updated := drives[0]
	updated.UseNativeUNC = true
	if _, err := cfg.UpsertDrive(updated, "", false, "", false); err != nil {
		t.Fatalf("UpsertDrive UseNativeUNC=true failed: %v", err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("reload after true: %v", err)
	}
	if !reloaded.ListDrives()[0].UseNativeUNC {
		t.Fatal("expected UseNativeUNC=true after reload")
	}

	updated = reloaded.ListDrives()[0]
	updated.UseNativeUNC = false
	if _, err := reloaded.UpsertDrive(updated, "", false, "", false); err != nil {
		t.Fatalf("UpsertDrive UseNativeUNC=false failed: %v", err)
	}
	reloaded2, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("reload after false: %v", err)
	}
	if reloaded2.ListDrives()[0].UseNativeUNC {
		t.Fatal("expected UseNativeUNC=false after reload")
	}
}