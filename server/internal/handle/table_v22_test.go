//go:build windows

package handle

import (
	"testing"
	"time"
)

func TestHandleTableUpdatePathReindexes(t *testing.T) {
	tbl := NewTable(30 * time.Second)
	defer tbl.Stop()

	id := tbl.Put(&Entry{
		SessionID:  "s1",
		UserID:     1,
		Username:   "alice",
		ShareID:    7,
		ShareName:  "docs",
		RelPath:    "/old/Report.docx",
		FullPath:   `D:\Share\old\Report.docx`,
		AccessMode: 0x00000002, // FILE_WRITE_DATA (fine-grained NT mask)
	})

	if !tbl.UpdatePath(id, "s1", "/new/Renamed.docx", `D:\Share\new\Renamed.docx`) {
		t.Fatal("UpdatePath returned false")
	}
	if v, _ := tbl.FindConflictingHandle(7, "/old/Report.docx", "s2"); v != nil {
		t.Fatalf("stale index entry remained for old path: %+v", v)
	}
	v2, _ := tbl.FindConflictingHandle(7, "/new/renamed.docx", "s2")
	if v2 == nil || v2.HandleID != id || v2.RelPath != "/new/Renamed.docx" {
		t.Fatalf("expected updated index hit for new path, got %+v", v2)
	}

	e, ok := tbl.Get(id)
	if !ok {
		t.Fatal("handle missing")
	}
	e.LockDirEnum()
	e.UnlockDirEnum()
}
