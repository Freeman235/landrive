//go:build windows

package winfspnative

import (
	"testing"
	"unsafe"
)

func TestWinFspNativeABISizesAndOffsets(t *testing.T) {
	var vp VolumeParams
	if got := unsafe.Sizeof(vp); got != 504 {
		t.Fatalf("sizeof(VolumeParams) = %d, want 504", got)
	}
	if off := unsafe.Offsetof(vp.VolumeCreationTime); off != 8 {
		t.Fatalf("offsetof(VolumeParams.VolumeCreationTime) = %d, want 8", off)
	}
	if off := unsafe.Offsetof(vp.Flags); off != 36 {
		t.Fatalf("offsetof(VolumeParams.Flags) = %d, want 36", off)
	}
	if off := unsafe.Offsetof(vp.Prefix); off != 40 {
		t.Fatalf("offsetof(VolumeParams.Prefix) = %d, want 40", off)
	}
	if off := unsafe.Offsetof(vp.FileSystemName); off != 424 {
		t.Fatalf("offsetof(VolumeParams.FileSystemName) = %d, want 424", off)
	}
	if off := unsafe.Offsetof(vp.TimeoutValidFlags); off != 456 {
		t.Fatalf("offsetof(VolumeParams.TimeoutValidFlags) = %d, want 456", off)
	}
	if off := unsafe.Offsetof(vp.VolumeInfoTimeout); off != 460 {
		t.Fatalf("offsetof(VolumeParams.VolumeInfoTimeout) = %d, want 460", off)
	}
	if off := unsafe.Offsetof(vp.Reserved64); off != 488 {
		t.Fatalf("offsetof(VolumeParams.Reserved64) = %d, want 488", off)
	}

	var vi VolumeInfo
	if got := unsafe.Sizeof(vi); got != 88 {
		t.Fatalf("sizeof(VolumeInfo) = %d, want 88", got)
	}
	if off := unsafe.Offsetof(vi.VolumeLabelLength); off != 16 {
		t.Fatalf("offsetof(VolumeInfo.VolumeLabelLength) = %d, want 16", off)
	}
	if off := unsafe.Offsetof(vi.VolumeLabel); off != 18 {
		t.Fatalf("offsetof(VolumeInfo.VolumeLabel) = %d, want 18", off)
	}

	var fi FileInfo
	if got := unsafe.Sizeof(fi); got != 72 {
		t.Fatalf("sizeof(FileInfo) = %d, want 72", got)
	}
	if off := unsafe.Offsetof(fi.AllocationSize); off != 8 {
		t.Fatalf("offsetof(FileInfo.AllocationSize) = %d, want 8", off)
	}
	if off := unsafe.Offsetof(fi.FileSize); off != 16 {
		t.Fatalf("offsetof(FileInfo.FileSize) = %d, want 16", off)
	}
	if off := unsafe.Offsetof(fi.CreationTime); off != 24 {
		t.Fatalf("offsetof(FileInfo.CreationTime) = %d, want 24", off)
	}
	if off := unsafe.Offsetof(fi.ChangeTime); off != 48 {
		t.Fatalf("offsetof(FileInfo.ChangeTime) = %d, want 48", off)
	}
	if off := unsafe.Offsetof(fi.IndexNumber); off != 56 {
		t.Fatalf("offsetof(FileInfo.IndexNumber) = %d, want 56", off)
	}
	if off := unsafe.Offsetof(fi.EaSize); off != 68 {
		t.Fatalf("offsetof(FileInfo.EaSize) = %d, want 68", off)
	}

	var ofi OpenFileInfo
	if off := unsafe.Offsetof(ofi.NormalizedName); off != 72 {
		t.Fatalf("offsetof(OpenFileInfo.NormalizedName) = %d, want 72", off)
	}
	if off := unsafe.Offsetof(ofi.NormalizedNameSize); off != 80 {
		t.Fatalf("offsetof(OpenFileInfo.NormalizedNameSize) = %d, want 80", off)
	}

	var di DirInfoHeader
	if got := unsafe.Sizeof(di); got != 104 {
		t.Fatalf("sizeof(DirInfoHeader) = %d, want 104", got)
	}
	if off := unsafe.Offsetof(di.FileInfo); off != 8 {
		t.Fatalf("offsetof(DirInfoHeader.FileInfo) = %d, want 8", off)
	}
	if off := unsafe.Offsetof(di.NextOffset); off != 80 {
		t.Fatalf("offsetof(DirInfoHeader.NextOffset) = %d, want 80", off)
	}

	var iface FileSystemInterface
	if got := unsafe.Sizeof(iface); got != 512 {
		t.Fatalf("sizeof(FileSystemInterface) = %d, want 512 (64 slots)", got)
	}
	if off := unsafe.Offsetof(iface.GetVolumeInfo); off != 0 {
		t.Fatalf("slot 0 GetVolumeInfo offset = %d, want 0", off)
	}
	if off := unsafe.Offsetof(iface.Cleanup); off != 6*8 {
		t.Fatalf("slot 6 Cleanup offset = %d, want 48", off)
	}
	if off := unsafe.Offsetof(iface.ReadDirectory); off != 18*8 {
		t.Fatalf("slot 18 ReadDirectory offset = %d, want 144", off)
	}
	if off := unsafe.Offsetof(iface.GetDirInfoByName); off != 24*8 {
		t.Fatalf("slot 24 GetDirInfoByName offset = %d, want 192", off)
	}
	if off := unsafe.Offsetof(iface.SetDelete); off != 26*8 {
		t.Fatalf("slot 26 SetDelete offset = %d, want 208", off)
	}
	if off := unsafe.Offsetof(iface.DispatcherStopped); off != 32*8 {
		t.Fatalf("slot 32 DispatcherStopped offset = %d, want 256", off)
	}

	var fsh fileSystemHeader
	if off := unsafe.Offsetof(fsh.UserContext); off != 8 {
		t.Fatalf("offsetof(fileSystemHeader.UserContext) = %d, want 8", off)
	}
}

func TestSecurityDescriptorsAndVolumeHelpers(t *testing.T) {
	rw, err := GetCachedSecurityDescriptor(false)
	if err != nil || len(rw) == 0 {
		t.Fatalf("GetCachedSecurityDescriptor(false) failed: len=%d err=%v", len(rw), err)
	}
	ro, err := GetCachedSecurityDescriptor(true)
	if err != nil || len(ro) == 0 {
		t.Fatalf("GetCachedSecurityDescriptor(true) failed: len=%d err=%v", len(ro), err)
	}
	var sz uintptr
	if st := CopySecurityDescriptor(rw, 0, uintptr(unsafe.Pointer(&sz))); st != StatusBufferOverflow || sz != uintptr(len(rw)) {
		t.Fatalf("size query failed: st=0x%X sz=%d want=%d", st, sz, len(rw))
	}
	buf := make([]byte, len(rw))
	if st := CopySecurityDescriptor(rw, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz))); st != StatusSuccess {
		t.Fatalf("copy SD failed: st=0x%X", st)
	}

	var vi VolumeInfo
	vi.SetVolumeLabel("LanDriveTest")
	if vi.VolumeLabelLength != uint16(len("LanDriveTest")*2) {
		t.Fatalf("unexpected VolumeLabelLength: %d", vi.VolumeLabelLength)
	}
}

func TestOpenFileInfoNormalizedName(t *testing.T) {
	var raw [64]uint16
	ofi := OpenFileInfo{
		NormalizedName:     uintptr(unsafe.Pointer(&raw[0])),
		NormalizedNameSize: uint16(len(raw) * 2),
	}
	want := `\Dir\CaseTest.txt`
	ofi.SetNormalizedName(want)
	if ofi.NormalizedNameSize != uint16(len(want)*2) {
		t.Fatalf("NormalizedNameSize = %d, want %d", ofi.NormalizedNameSize, len(want)*2)
	}
}
