//go:build windows

package config

import (
	"path/filepath"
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
