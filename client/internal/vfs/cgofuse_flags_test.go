//go:build windows

package vfs

import (
	"os"
	"testing"

	"github.com/winfsp/cgofuse/fuse"
	"landrive/shared/protocol"
)

func TestWinFspNoCGOFlagsNotSwapped(t *testing.T) {
	if fuse.O_CREAT != 0x0100 || fuse.O_TRUNC != 0x0200 || fuse.O_EXCL != 0x0400 {
		t.Fatalf("unexpected cgofuse flags: O_CREAT=0x%x O_TRUNC=0x%x O_EXCL=0x%x",
			fuse.O_CREAT, fuse.O_TRUNC, fuse.O_EXCL)
	}
	// 0x0502 = O_RDWR | O_CREAT | O_EXCL (WinFsp-FUSE CreateNew)
	osFlags := fuseFlagsToOS(fuse.O_RDWR | fuse.O_CREAT | fuse.O_EXCL)
	if (osFlags&os.O_EXCL) == 0 || (osFlags&os.O_TRUNC) != 0 {
		t.Fatalf("CreateNew flags mis-mapped to osFlags=0x%x", osFlags)
	}
	_, _, disp := translateOpenFlags(fuse.O_RDWR | fuse.O_CREAT | fuse.O_EXCL)
	if disp != protocol.CreateNew {
		t.Fatalf("expected protocol.CreateNew (%d), got %d", protocol.CreateNew, disp)
	}
}
