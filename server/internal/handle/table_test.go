//go:build windows

package handle

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func openTempHandle(t *testing.T) windows.Handle {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lock.bin")
	if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHandleAcquirePreventsCloseWhileInFlight(t *testing.T) {
	tbl := NewTable(30 * time.Second)
	defer tbl.Stop()

	h := openTempHandle(t)
	hid := tbl.Put(&Entry{
		SessionID: "s1",
		UserID:    10,
		Username:  "alice",
		ShareID:   1,
		ShareName: "share1",
		RelPath:   "/a.txt",
		OSHandle:  h,
	})

	entry, ok := tbl.Get(hid)
	if !ok {
		t.Fatalf("expected handle in table")
	}
	oh, aOK := entry.AcquireHandle()
	if !aOK || oh != h {
		t.Fatalf("expected AcquireHandle to succeed")
	}

	var closeDone atomic.Bool
	go func() {
		tbl.ForceUnlock(hid)
		closeDone.Store(true)
	}()

	time.Sleep(60 * time.Millisecond)
	if closeDone.Load() {
		t.Fatalf("ForceUnlock closed OSHandle while I/O was still holding AcquireHandle")
	}

	entry.ReleaseHandle()
	deadline := time.Now().Add(time.Second)
	for !closeDone.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !closeDone.Load() {
		t.Fatalf("ForceUnlock did not complete after ReleaseHandle")
	}
	if _, again := entry.AcquireHandle(); again {
		t.Fatalf("expected AcquireHandle to fail after ForceUnlock closed handle")
	}
}

func TestKickUserAndListByShareFilter(t *testing.T) {
	tbl := NewTable(30 * time.Second)
	defer tbl.Stop()

	var connClosed atomic.Bool
	tbl.RegisterSession("s-u1", 101, "bob", "10.0.0.2", "PC-BOB", 1, "S1", func() {
		connClosed.Store(true)
	}, nil)
	tbl.RegisterSession("s-u2", 202, "carol", "10.0.0.3", "PC-CAROL", 2, "S2", nil, nil)

	tbl.Put(&Entry{SessionID: "s-u1", UserID: 101, Username: "bob", ShareID: 1, ShareName: "S1", RelPath: "/doc.docx", OSHandle: openTempHandle(t)})
	tbl.Put(&Entry{SessionID: "s-u2", UserID: 202, Username: "carol", ShareID: 2, ShareName: "S2", RelPath: "/sheet.xlsx", OSHandle: openTempHandle(t)})

	s1Only := tbl.ListByShareAndPath(1, "")
	if len(s1Only) != 1 || s1Only[0].ShareID != 1 {
		t.Fatalf("expected ListByShareAndPath(1, \"\") to filter by shareID=1, got %+v", s1Only)
	}

	kicked := tbl.KickUserSessions(101)
	if kicked != 1 || !connClosed.Load() {
		t.Fatalf("expected KickUserSessions(101) to kick 1 session and close conn, kicked=%d closed=%v", kicked, connClosed.Load())
	}
	if got := tbl.ActiveHandleCount(); got != 1 {
		t.Fatalf("expected 1 remaining handle after kicking user 101, got %d", got)
	}
}

func TestHandleTablePathIndexLifecycle(t *testing.T) {
	tbl := NewTable(30 * time.Second)
	defer tbl.Stop()

	id1 := tbl.Put(&Entry{
		SessionID:  "s1",
		UserID:     1,
		Username:   "alice",
		ShareID:    10,
		ShareName:  "docs",
		RelPath:    `Folder\Report.xlsx`,
		FullPath:   `D:\Shares\docs\Folder\Report.xlsx`,
		AccessMode: 0x80000000, // read
	})
	id2 := tbl.Put(&Entry{
		SessionID:  "s2",
		UserID:     2,
		Username:   "bob",
		ShareID:    10,
		ShareName:  "docs",
		RelPath:    "folder/report.xlsx",
		FullPath:   `D:\Shares\docs\Folder\Report.xlsx`,
		AccessMode: 0x40000000, // write
	})

	// Different casing/slashes must match the same index bucket and prefer write handle.
	view, _ := tbl.FindConflictingHandle(10, "FOLDER\\REPORT.XLSX", "s3")
	if view == nil || view.HandleID != id2 || view.Username != "bob" {
		t.Fatalf("expected conflict on write handle id=%d (bob), got %+v", id2, view)
	}

	// Excluding s2 should fall back to s1's read handle.
	view2, _ := tbl.FindConflictingHandle(10, "folder/report.xlsx", "s2")
	if view2 == nil || view2.HandleID != id1 || view2.Username != "alice" {
		t.Fatalf("expected fallback conflict on id=%d (alice), got %+v", id1, view2)
	}

	// ForceUnlock removes id2 and cleans up bucket entry.
	if _, ok := tbl.ForceUnlock(id2); !ok {
		t.Fatalf("ForceUnlock(%d) failed", id2)
	}
	if view3, _ := tbl.FindConflictingHandle(10, "folder/report.xlsx", "s1"); view3 != nil {
		t.Fatalf("expected no conflict after ForceUnlock, got %+v", view3)
	}

	// CloseSessionHandles removes id1 and deletes empty bucket.
	if n := tbl.CloseSessionHandles("s1"); n != 1 {
		t.Fatalf("expected 1 handle closed for s1, got %d", n)
	}
	tbl.idxMu.RLock()
	idxLen := len(tbl.pathIdx)
	tbl.idxMu.RUnlock()
	if idxLen != 0 {
		t.Fatalf("expected empty pathIdx after cleanup, got %d buckets", idxLen)
	}
}
