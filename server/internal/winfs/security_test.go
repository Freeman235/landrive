//go:build windows

package winfs

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

func TestValidateACLSafety(t *testing.T) {
	blocked := []string{
		`C:\`,
		`C:\Windows`,
		`C:\Windows\System32`,
		`C:\Program Files`,
		`C:\Program Files\SomeApp`,
		`C:\Program Files (x86)\SomeApp`,
		`C:\ProgramData`,
		`C:\ProgramData\Postgres\data`,
		`C:\Users`,
		`C:\Users\Alice`,
	}
	for _, p := range blocked {
		if danger, _ := ValidateACLSafety(p); !danger {
			t.Errorf("expected ValidateACLSafety(%q) to block", p)
		}
	}

	allowed := []string{
		`C:\Users\Alice\SharedDocs`,
		`D:\LanDriveShares\Finance`,
	}
	for _, p := range allowed {
		if danger, reason := ValidateACLSafety(p); danger {
			t.Errorf("expected ValidateACLSafety(%q) to allow, got blocked: %s", p, reason)
		}
	}
}

func TestVerifyHandleWithinRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	inFile := filepath.Join(root, "inside.txt")
	outFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(inFile, []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outFile, []byte("nope"), 0644); err != nil {
		t.Fatal(err)
	}

	openRead := func(p string) windows.Handle {
		ptr, err := toExtendedPath(p)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	hIn := openRead(inFile)
	defer windows.CloseHandle(hIn)
	if code := VerifyHandleWithinRoot(hIn, root); code != protocol.ErrOK {
		t.Fatalf("expected inside file to pass VerifyHandleWithinRoot, got code=%d", code)
	}

	hOut := openRead(outFile)
	defer windows.CloseHandle(hOut)
	if code := VerifyHandleWithinRoot(hOut, root); code != protocol.ErrPermissionDenied {
		t.Fatalf("expected outside file to be rejected by VerifyHandleWithinRoot, got code=%d", code)
	}
}
