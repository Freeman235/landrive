//go:build windows

package winfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

func TestVerifyAndNormalizeHandleCasePreserving(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "ProjectDocs")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(sub, "CaseTest.txt")
	if err := os.WriteFile(fp, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	// Open using all-lowercase path; VerifyAndNormalizeHandle must restore true on-disk case.
	lowPath := filepath.Join(root, "projectdocs", "casetest.txt")
	h, attr, action, code := OpenFilePassthroughEx(
		lowPath,
		protocol.AccessGenericRead,
		protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete,
		protocol.OpenExisting,
		windows.FILE_FLAG_DELETE_ON_CLOSE, // must be stripped by 0x7FFF mask!
		protocol.OpenFlagNonDirectoryOnly,
		0,
	)
	if code != protocol.ErrOK {
		t.Fatalf("OpenFilePassthroughEx failed: code=%d", code)
	}
	if action != protocol.OpenActionOpened {
		t.Fatalf("expected OpenActionOpened, got %d", action)
	}
	if attr.IndexNumber == 0 {
		t.Fatalf("expected non-zero IndexNumber from GetAttrByHandle")
	}
	canonical, vCode := VerifyAndNormalizeHandle(h, root)
	_ = windows.CloseHandle(h)
	if vCode != protocol.ErrOK || canonical != "/ProjectDocs/CaseTest.txt" {
		t.Fatalf("VerifyAndNormalizeHandle = (%q, %d), want (\"/ProjectDocs/CaseTest.txt\", ErrOK)", canonical, vCode)
	}
	// File must still exist because FILE_FLAG_DELETE_ON_CLOSE in Attributes was stripped.
	if _, err := os.Stat(fp); err != nil {
		t.Fatalf("file was unexpectedly deleted; attribute mask failed: %v", err)
	}
}

func TestOpenFlagsDirAndNonDirAndAction(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "MyDir")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(root, "newfile.bin")

	// Opening a file with DirectoryOnly must fail with ErrNotDir.
	hNew, attr, action, code := OpenFilePassthroughEx(fp, protocol.AccessGenericRead|protocol.AccessGenericWrite, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.CreateAlways, 0, protocol.OpenFlagNonDirectoryOnly, 8192)
	if code != protocol.ErrOK || action != protocol.OpenActionCreated {
		t.Fatalf("CreateAlways new file failed: action=%d code=%d", action, code)
	}
	if attr.AllocationSize < 8192 {
		t.Logf("note: allocation size=%d (filesystem may round/ignore prealloc)", attr.AllocationSize)
	}
	_ = windows.CloseHandle(hNew)

	// Re-open with CreateAlways must report OpenActionOverwritten.
	hOvr, _, action2, code2 := OpenFilePassthroughEx(fp, protocol.AccessGenericWrite, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.CreateAlways, 0, 0, 0)
	if code2 != protocol.ErrOK || action2 != protocol.OpenActionOverwritten {
		t.Fatalf("CreateAlways existing file: action=%d code=%d, want OpenActionOverwritten", action2, code2)
	}
	_ = windows.CloseHandle(hOvr)

	if _, _, _, c := OpenFilePassthroughEx(fp, protocol.AccessGenericRead, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0, protocol.OpenFlagDirectoryOnly, 0); c != protocol.ErrNotDir {
		t.Fatalf("expected ErrNotDir for file with DirectoryOnly, got %d", c)
	}
	if _, _, _, c := OpenFilePassthroughEx(sub, protocol.AccessGenericRead, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0, protocol.OpenFlagNonDirectoryOnly, 0); c != protocol.ErrIsDir {
		t.Fatalf("expected ErrIsDir for dir with NonDirectoryOnly, got %d", c)
	}
}

func TestValidateDirPatternBlocksTraversal(t *testing.T) {
	blocked := []string{`a\b`, `a/b`, `file:ads`, `..`, `a..b`, "bad\x00name"}
	for _, p := range blocked {
		if _, ok := ValidateDirPattern(p); ok {
			t.Errorf("expected pattern %q to be rejected", p)
		}
	}
	allowed := []string{"", "*", "CaseTest.txt", "*.docx", "report?.pdf"}
	for _, p := range allowed {
		if _, ok := ValidateDirPattern(p); !ok {
			t.Errorf("expected pattern %q to be allowed", p)
		}
	}
}

func TestReadDirPatternAndByHandle(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"Alpha.txt", "Beta.log", "Gamma.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	entries, _, _, code := ReadDirPagedWithPattern(dir, "*.txt", 0, 100)
	if code != protocol.ErrOK || len(entries) != 2 {
		t.Fatalf("ReadDirPagedWithPattern(*.txt) = len=%d code=%d, want 2", len(entries), code)
	}

	h, _, _, oCode := OpenFilePassthroughEx(dir, windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0, protocol.OpenFlagBackupSemantics|protocol.OpenFlagDirectoryOnly, 0)
	if oCode != protocol.ErrOK {
		t.Fatalf("open dir handle failed: %d", oCode)
	}
	defer windows.CloseHandle(h)

	byH, hasMore, rCode := ReadDirByHandle(h, true, 100)
	if rCode != protocol.ErrOK || hasMore || len(byH) != 3 {
		t.Fatalf("ReadDirByHandle = len=%d hasMore=%v code=%d, want 3", len(byH), hasMore, rCode)
	}
	for _, e := range byH {
		if e.IndexNumber == 0 {
			t.Fatalf("expected non-zero IndexNumber for %s", e.Name)
		}
	}
}

func TestSetBasicInfoAndDeleteDisposition(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "disp.txt")
	if err := os.WriteFile(fp, []byte("delete me"), 0644); err != nil {
		t.Fatal(err)
	}
	h, _, _, code := OpenFilePassthroughEx(fp, protocol.AccessGenericRead|protocol.AccessGenericWrite|protocol.AccessDelete, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0, 0, 0)
	if code != protocol.ErrOK {
		t.Fatalf("open failed: %d", code)
	}
	targetMtime := time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	if sCode := SetBasicInfoByHandle(fp, h, 0, 0, targetMtime, 0, protocol.PreserveAccessTime, windows.FILE_ATTRIBUTE_ARCHIVE, true); sCode != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		t.Fatalf("SetBasicInfoByHandle failed: %d", sCode)
	}
	attr, gCode := GetAttrByHandle(h, "disp.txt")
	if gCode != protocol.ErrOK || attr.ModifyTimeNs != targetMtime {
		_ = windows.CloseHandle(h)
		t.Fatalf("mtime mismatch: got=%d want=%d code=%d", attr.ModifyTimeNs, targetMtime, gCode)
	}
	// Mark for delete, then cancel, and verify file survives close.
	if dCode := SetDeleteDispositionByHandle(h, true); dCode != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		t.Fatalf("SetDeleteDisposition(true) failed: %d", dCode)
	}
	if dCode := SetDeleteDispositionByHandle(h, false); dCode != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		t.Fatalf("SetDeleteDisposition(false) failed: %d", dCode)
	}
	_ = windows.CloseHandle(h)
	if _, err := os.Stat(fp); err != nil {
		t.Fatalf("file should survive cancelled delete disposition: %v", err)
	}

	// Now delete via disposition.
	h2, _, _, code2 := OpenFilePassthroughEx(fp, protocol.AccessDelete, protocol.ShareRead|protocol.ShareWrite|protocol.ShareDelete, protocol.OpenExisting, 0, 0, 0)
	if code2 != protocol.ErrOK {
		t.Fatalf("reopen for delete failed: %d", code2)
	}
	if dCode := SetDeleteDispositionByHandle(h2, true); dCode != protocol.ErrOK {
		_ = windows.CloseHandle(h2)
		t.Fatalf("SetDeleteDisposition(true) failed: %d", dCode)
	}
	_ = windows.CloseHandle(h2)
	if _, err := os.Stat(fp); !os.IsNotExist(err) {
		t.Fatalf("expected file removed after delete disposition close, err=%v", err)
	}
	_ = strings.ToLower("ok")
}
