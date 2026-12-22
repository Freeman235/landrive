//go:build windows

package winfs

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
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

func TestTruncateHandleAtomicAndReadDirPaged(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(fp, []byte("0123456789abcdef"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}

	h, attr, code := OpenFilePassthrough(fp, protocol.AccessGenericRead|protocol.AccessGenericWrite, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0)
	if code != protocol.ErrOK {
		t.Fatalf("OpenFilePassthrough failed: %v", code)
	}
	if attr.Size != 16 {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected initial size 16, got %d", attr.Size)
	}
	if tCode := TruncateHandle(h, 6); tCode != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		t.Fatalf("TruncateHandle shrink failed: %v", tCode)
	}
	after, gCode := GetAttrByHandle(h, "sample.bin")
	if gCode != protocol.ErrOK || after.Size != 6 {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected size 6 after shrink, got size=%d code=%v", after.Size, gCode)
	}
	if tCode := TruncateHandle(h, 32); tCode != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		t.Fatalf("TruncateHandle extend failed: %v", tCode)
	}
	after2, gCode2 := GetAttrByHandle(h, "sample.bin")
	_ = windows.CloseHandle(h)
	if gCode2 != protocol.ErrOK || after2.Size != 32 {
		t.Fatalf("expected size 32 after extend, got size=%d code=%v", after2.Size, gCode2)
	}

	entries, hasMore, nextOff, rCode := ReadDirPaged(dir, 0, 100)
	if rCode != protocol.ErrOK || hasMore || nextOff != 2 || len(entries) != 2 {
		t.Fatalf("ReadDirPaged unexpected: len=%d hasMore=%v nextOff=%d code=%v", len(entries), hasMore, nextOff, rCode)
	}
}
