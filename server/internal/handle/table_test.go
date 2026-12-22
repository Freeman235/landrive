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
