//go:build windows

package winfs

import (
	"os"
	"path/filepath"
	"testing"

	"landrive/shared/protocol"
)

func TestResolveSafePathGuard(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "docs")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}

	got, code := ResolveSafePath(root, "/docs/report.xlsx")
	if code != protocol.ErrOK {
		t.Fatalf("expected ErrOK, got %v", code)
	}
	want := filepath.Join(root, "docs", "report.xlsx")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Attempt ".." traversal outside hostRoot.
	if _, code := ResolveSafePath(root, "../../Windows/System32/cmd.exe"); code == protocol.ErrOK {
		t.Fatalf("expected traversal path to be rejected")
	}

	// Attempt NTFS alternate data stream / drive injection.
	if _, code := ResolveSafePath(root, "docs/secret.txt:ads"); code == protocol.ErrOK {
		t.Fatalf("expected colon stream injection to be rejected")
	}
}
