//go:build windows

package vfs

import (
	"testing"

	"landrive/client/internal/winfspnative"
	"landrive/shared/protocol"
)

func TestLanDriveNativeFSHelpersAndFallbackEnv(t *testing.T) {
	if got := ntToRel(`\18-软件安装包\CaseTest.txt`); got != "/18-软件安装包/CaseTest.txt" {
		t.Fatalf("ntToRel mismatch: %q", got)
	}
	if got := relToNT("/18-软件安装包/CaseTest.txt"); got != `\18-软件安装包\CaseTest.txt` {
		t.Fatalf("relToNT mismatch: %q", got)
	}
	if got := ntToRel(`\`); got != "/" {
		t.Fatalf("ntToRel root mismatch: %q", got)
	}
	if got := relToNT("/"); got != `\` {
		t.Fatalf("relToNT root mismatch: %q", got)
	}

	if st := mapProtoToNTSTATUS(protocol.ErrNotFound); st != winfspnative.StatusObjectNameNotFound {
		t.Fatalf("ErrNotFound mapped to 0x%X", st)
	}
	if st := mapProtoToNTSTATUS(protocol.ErrSharingViolation); st != winfspnative.StatusSharingViolation {
		t.Fatalf("ErrSharingViolation mapped to 0x%X", st)
	}
	if st := mapProtoToNTSTATUS(protocol.ErrAlreadyExists); st != winfspnative.StatusObjectNameCollision {
		t.Fatalf("ErrAlreadyExists mapped to 0x%X", st)
	}

	t.Setenv("LANDRIVE_LEGACY_FUSE", "")
	if useLegacyFuseForLanDrive() {
		t.Fatal("expected native engine by default")
	}
	t.Setenv("LANDRIVE_LEGACY_FUSE", "1")
	if !useLegacyFuseForLanDrive() {
		t.Fatal("expected legacy cgofuse when LANDRIVE_LEGACY_FUSE=1")
	}
}
