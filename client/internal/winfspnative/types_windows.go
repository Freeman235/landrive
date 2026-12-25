//go:build windows

package winfspnative

import (
	"unicode/utf16"
	"unsafe"
)

// NTSTATUS codes used across WinFsp native callbacks.
type NTSTATUS uint32

const (
	StatusSuccess             NTSTATUS = 0x00000000
	StatusPending             NTSTATUS = 0x00000103
	StatusBufferOverflow      NTSTATUS = 0x80000005
	StatusNoMoreFiles         NTSTATUS = 0x80000006
	StatusInvalidHandle       NTSTATUS = 0xC0000008
	StatusInvalidParameter    NTSTATUS = 0xC000000D
	StatusNoSuchFile          NTSTATUS = 0xC000000F
	StatusEndOfFile           NTSTATUS = 0xC0000011
	StatusAccessDenied        NTSTATUS = 0xC0000022
	StatusBufferTooSmall      NTSTATUS = 0xC0000023
	StatusObjectNameInvalid   NTSTATUS = 0xC0000033
	StatusObjectNameNotFound  NTSTATUS = 0xC0000034
	StatusObjectNameCollision NTSTATUS = 0xC0000035
	StatusObjectPathNotFound  NTSTATUS = 0xC000003A
	StatusSharingViolation    NTSTATUS = 0xC0000043
	StatusDeletePending       NTSTATUS = 0xC0000056
	StatusDiskFull            NTSTATUS = 0xC000007F
	StatusMediaWriteProtected NTSTATUS = 0xC00000A2
	StatusNotImplemented      NTSTATUS = 0xC0000002
	StatusNotSupported        NTSTATUS = 0xC00000BB
	StatusFileIsADirectory    NTSTATUS = 0xC00000BA
	StatusDirectoryNotEmpty   NTSTATUS = 0xC0000101
	StatusNotADirectory       NTSTATUS = 0xC0000103
	StatusCannotDelete        NTSTATUS = 0xC0000121
	StatusIoTimeout           NTSTATUS = 0xC00000B5
	StatusNetworkUnreachable  NTSTATUS = 0xC000023C
	StatusInternalError       NTSTATUS = 0xC00000E5
)

// NT CreateOptions bits passed by WinFsp to Create and Open.
const (
	FileDirectoryFile         uint32 = 0x00000001
	FileNonDirectoryFile      uint32 = 0x00000040
	FileDeleteOnClose         uint32 = 0x00001000
	FileOpenForBackupIntent   uint32 = 0x00004000
	FileOpenReparsePoint      uint32 = 0x00200000
	FileOpenNoRecall          uint32 = 0x00400000
)

// WinFsp Cleanup flags (matches FspCleanup* enum in winfsp.h).
const (
	CleanupDelete            uint32 = 0x01
	CleanupSetAllocationSize uint32 = 0x02
	CleanupSetArchiveBit     uint32 = 0x10
	CleanupSetLastAccessTime uint32 = 0x20
	CleanupSetLastWriteTime  uint32 = 0x40
	CleanupSetChangeTime     uint32 = 0x80
)

// WinFsp kernel device names.
const (
	DiskDeviceName = "WinFsp.Disk"
	NetDeviceName  = "WinFsp.Net"
)

// VolumeParams bitfield masks matching FSP_FSCTL_VOLUME_PARAMS_V0 flags (offset 36).
const (
	vpCaseSensitiveSearch          uint32 = 1 << 0
	vpCasePreservedNames           uint32 = 1 << 1
	vpUnicodeOnDisk                uint32 = 1 << 2
	vpPersistentAcls               uint32 = 1 << 3
	vpReparsePoints                uint32 = 1 << 4
	vpReparsePointsAccessCheck     uint32 = 1 << 5
	vpNamedStreams                 uint32 = 1 << 6
	vpHardLinks                    uint32 = 1 << 7
	vpExtendedAttributes           uint32 = 1 << 8
	vpReadOnlyVolume               uint32 = 1 << 9
	vpPostCleanupWhenModifiedOnly  uint32 = 1 << 10
	vpPassQueryDirectoryPattern    uint32 = 1 << 11
	vpAlwaysUseDoubleBuffering     uint32 = 1 << 12
	vpPassQueryDirectoryFileName   uint32 = 1 << 13
	vpFlushAndPurgeOnCleanup       uint32 = 1 << 14
	vpDeviceControl                uint32 = 1 << 15
	vpUmFileContextIsUserContext2  uint32 = 1 << 16
	vpUmFileContextIsFullContext   uint32 = 1 << 17
	vpUmNoReparsePointsDirCheck    uint32 = 1 << 18
	vpAllowOpenInKernelMode        uint32 = 1 << 24
	vpCasePreservedExtAttributes   uint32 = 1 << 25
	vpWslFeatures                  uint32 = 1 << 26
	vpDirectoryMarkerAsNextOffset  uint32 = 1 << 27
	vpRejectIrpPriorToTransact0    uint32 = 1 << 28
	vpSupportsPosixUnlinkRename    uint32 = 1 << 29
	vpPostDispositionWhenNecessary uint32 = 1 << 30
)

// VolumeParams V1 TimeoutValidFlags bitfield masks (offset 456).
const (
	vpV1VolumeInfoTimeoutValid uint32 = 1 << 0
	vpV1DirInfoTimeoutValid    uint32 = 1 << 1
	vpV1SecurityTimeoutValid   uint32 = 1 << 2
	vpV1StreamInfoTimeoutValid uint32 = 1 << 3
	vpV1EaTimeoutValid         uint32 = 1 << 4
)

// Operation guard strategy (matches FSP_FILE_SYSTEM_OPERATION_GUARD_STRATEGY).
const (
	OpGuardStrategyFine   uint32 = 0
	OpGuardStrategyCoarse uint32 = 1
)

// VolumeParams mirrors FSP_FSCTL_VOLUME_PARAMS (strictly 504 bytes).
type VolumeParams struct {
	Version                  uint16      // offset 0
	SectorSize               uint16      // offset 2
	SectorsPerAllocationUnit uint16      // offset 4
	MaxComponentLength       uint16      // offset 6
	VolumeCreationTime       uint64      // offset 8
	VolumeSerialNumber       uint32      // offset 16
	TransactTimeout          uint32      // offset 20
	IrpTimeout               uint32      // offset 24
	IrpCapacity              uint32      // offset 28
	FileInfoTimeout          uint32      // offset 32
	Flags                    uint32      // offset 36
	Prefix                   [192]uint16 // offset 40  (384 bytes)
	FileSystemName           [16]uint16  // offset 424 (32 bytes)
	TimeoutValidFlags        uint32      // offset 456 (V1 starts)
	VolumeInfoTimeout        uint32      // offset 460
	DirInfoTimeout           uint32      // offset 464
	SecurityTimeout          uint32      // offset 468
	StreamInfoTimeout        uint32      // offset 472
	EaTimeout                uint32      // offset 476
	FsextControlCode         uint32      // offset 480
	Reserved32               [1]uint32   // offset 484
	Reserved64               [2]uint64   // offset 488
}

func (vp *VolumeParams) SetFlag(mask uint32, enabled bool) {
	if enabled {
		vp.Flags |= mask
	} else {
		vp.Flags &^= mask
	}
}

func (vp *VolumeParams) SetCaseSensitiveSearch(v bool)         { vp.SetFlag(vpCaseSensitiveSearch, v) }
func (vp *VolumeParams) SetCasePreservedNames(v bool)          { vp.SetFlag(vpCasePreservedNames, v) }
func (vp *VolumeParams) SetUnicodeOnDisk(v bool)               { vp.SetFlag(vpUnicodeOnDisk, v) }
func (vp *VolumeParams) SetPersistentAcls(v bool)              { vp.SetFlag(vpPersistentAcls, v) }
func (vp *VolumeParams) SetReadOnlyVolume(v bool)              { vp.SetFlag(vpReadOnlyVolume, v) }
func (vp *VolumeParams) SetPostCleanupWhenModifiedOnly(v bool) { vp.SetFlag(vpPostCleanupWhenModifiedOnly, v) }
func (vp *VolumeParams) SetPassQueryDirectoryPattern(v bool)   { vp.SetFlag(vpPassQueryDirectoryPattern, v) }
func (vp *VolumeParams) SetPassQueryDirectoryFileName(v bool)  { vp.SetFlag(vpPassQueryDirectoryFileName, v) }
func (vp *VolumeParams) SetFlushAndPurgeOnCleanup(v bool)      { vp.SetFlag(vpFlushAndPurgeOnCleanup, v) }
func (vp *VolumeParams) SetUmFileContextIsUserContext2(v bool) { vp.SetFlag(vpUmFileContextIsUserContext2, v) }
func (vp *VolumeParams) SetSupportsPosixUnlinkRename(v bool)   { vp.SetFlag(vpSupportsPosixUnlinkRename, v) }
func (vp *VolumeParams) SetPostDispositionWhenNecessary(v bool) {
	vp.SetFlag(vpPostDispositionWhenNecessary, v)
}

func (vp *VolumeParams) SetVolumeInfoTimeout(ms uint32) {
	vp.TimeoutValidFlags |= vpV1VolumeInfoTimeoutValid
	vp.VolumeInfoTimeout = ms
}

func (vp *VolumeParams) SetDirInfoTimeout(ms uint32) {
	vp.TimeoutValidFlags |= vpV1DirInfoTimeoutValid
	vp.DirInfoTimeout = ms
}

func (vp *VolumeParams) SetSecurityTimeout(ms uint32) {
	vp.TimeoutValidFlags |= vpV1SecurityTimeoutValid
	vp.SecurityTimeout = ms
}

func (vp *VolumeParams) SetPrefix(prefix string) {
	copyUTF16Z(vp.Prefix[:], prefix)
}

func (vp *VolumeParams) SetFileSystemName(name string) {
	copyUTF16Z(vp.FileSystemName[:], name)
}

func copyUTF16Z(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) == 0 || s == "" {
		return
	}
	enc := utf16.Encode([]rune(s))
	if len(enc) >= len(dst) {
		enc = enc[:len(dst)-1]
	}
	copy(dst, enc)
}

// VolumeInfo mirrors FSP_FSCTL_VOLUME_INFO (strictly 88 bytes).
type VolumeInfo struct {
	TotalSize         uint64     // offset 0
	FreeSize          uint64     // offset 8
	VolumeLabelLength uint16     // offset 16 (bytes, no null terminator)
	VolumeLabel       [32]uint16 // offset 18 (64 bytes)
	_                 [3]uint16  // trailing alignment padding -> 88 bytes
}

func (vi *VolumeInfo) SetVolumeLabel(label string) {
	for i := range vi.VolumeLabel {
		vi.VolumeLabel[i] = 0
	}
	enc := utf16.Encode([]rune(label))
	if len(enc) > len(vi.VolumeLabel) {
		enc = enc[:len(vi.VolumeLabel)]
	}
	copy(vi.VolumeLabel[:], enc)
	vi.VolumeLabelLength = uint16(len(enc) * 2)
}

// FileInfo mirrors FSP_FSCTL_FILE_INFO (strictly 72 bytes).
type FileInfo struct {
	FileAttributes uint32 // offset 0
	ReparseTag     uint32 // offset 4
	AllocationSize uint64 // offset 8
	FileSize       uint64 // offset 16
	CreationTime   uint64 // offset 24
	LastAccessTime uint64 // offset 32
	LastWriteTime  uint64 // offset 40
	ChangeTime     uint64 // offset 48
	IndexNumber    uint64 // offset 56
	HardLinks      uint32 // offset 64
	EaSize         uint32 // offset 68
}

// OpenFileInfo mirrors FSP_FSCTL_OPEN_FILE_INFO (strictly 88 bytes on 64-bit Windows).
type OpenFileInfo struct {
	FileInfo           FileInfo // offset 0  (72 bytes)
	NormalizedName     uintptr  // offset 72 (PWSTR)
	NormalizedNameSize uint16   // offset 80 (bytes, without NUL)
	_                  [3]uint16
}

// SetNormalizedName writes the true-case normalized path (e.g. `\Dir\CaseTest.txt`) without NUL terminator.
func (ofi *OpenFileInfo) SetNormalizedName(winPath string) {
	if ofi == nil || ofi.NormalizedName == 0 || ofi.NormalizedNameSize < 2 || winPath == "" {
		return
	}
	enc := utf16.Encode([]rune(winPath))
	byteLen := len(enc) * 2
	if byteLen > int(ofi.NormalizedNameSize) {
		return
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ofi.NormalizedName)), int(ofi.NormalizedNameSize/2))
	copy(dst, enc)
	ofi.NormalizedNameSize = uint16(byteLen)
}

// DirInfoHeader mirrors FSP_FSCTL_DIR_INFO header (strictly 104 bytes before FileNameBuf[]).
type DirInfoHeader struct {
	Size       uint16   // offset 0
	_          [3]uint16
	FileInfo   FileInfo // offset 8  (72 bytes)
	NextOffset uint64   // offset 80
	Padding    [16]byte // offset 88 (total 24-byte union with NextOffset -> offset 104)
}

const DirInfoHeaderSize = 104

// BuildDirInfo allocates a contiguous FSP_FSCTL_DIR_INFO buffer with FileNameBuf populated.
func BuildDirInfo(name string, fi FileInfo) []byte {
	enc := utf16.Encode([]rune(name))
	size := DirInfoHeaderSize + len(enc)*2
	if size > 0xFFFF {
		enc = enc[:(0xFFFF-DirInfoHeaderSize)/2]
		size = DirInfoHeaderSize + len(enc)*2
	}
	buf := make([]byte, size)
	hdr := (*DirInfoHeader)(unsafe.Pointer(&buf[0]))
	hdr.Size = uint16(size)
	hdr.FileInfo = fi
	if len(enc) > 0 {
		dst := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[DirInfoHeaderSize])), len(enc))
		copy(dst, enc)
	}
	return buf
}

// FileSystemInterface mirrors FSP_FILE_SYSTEM_INTERFACE (strictly 512 bytes / 64 slots on 64-bit Windows).
type FileSystemInterface struct {
	GetVolumeInfo        uintptr // 0
	SetVolumeLabel       uintptr // 1
	GetSecurityByName    uintptr // 2
	Create               uintptr // 3
	Open                 uintptr // 4
	Overwrite            uintptr // 5
	Cleanup              uintptr // 6
	Close                uintptr // 7
	Read                 uintptr // 8
	Write                uintptr // 9
	Flush                uintptr // 10
	GetFileInfo          uintptr // 11
	SetBasicInfo         uintptr // 12
	SetFileSize          uintptr // 13
	CanDelete            uintptr // 14
	Rename               uintptr // 15
	GetSecurity          uintptr // 16
	SetSecurity          uintptr // 17
	ReadDirectory        uintptr // 18
	ResolveReparsePoints uintptr // 19
	GetReparsePoint      uintptr // 20
	SetReparsePoint      uintptr // 21
	DeleteReparsePoint   uintptr // 22
	GetStreamInfo        uintptr // 23
	GetDirInfoByName     uintptr // 24
	Control              uintptr // 25
	SetDelete            uintptr // 26
	CreateEx             uintptr // 27
	OverwriteEx          uintptr // 28
	GetEa                uintptr // 29
	SetEa                uintptr // 30
	Obsolete0            uintptr // 31
	DispatcherStopped    uintptr // 32
	Reserved             [31]uintptr
}

// fileSystemHeader maps the leading fields of FSP_FILE_SYSTEM to access UserContext safely.
type fileSystemHeader struct {
	Version     uint16
	UserContext uintptr
}

// FileTimeEpochDiff100ns is the number of 100ns ticks between 1601-01-01 and 1970-01-01.
const FileTimeEpochDiff100ns uint64 = 116444736000000000

// UnixNsToFileTime converts Unix nanoseconds to Windows FILETIME ticks (0 if <= 0).
func UnixNsToFileTime(ns int64) uint64 {
	if ns <= 0 {
		return 0
	}
	return uint64(ns/100) + FileTimeEpochDiff100ns
}

// FileTimeToUnixNs converts Windows FILETIME ticks to Unix nanoseconds (0 if <= epoch).
func FileTimeToUnixNs(ft uint64) int64 {
	if ft <= FileTimeEpochDiff100ns {
		return 0
	}
	return int64((ft - FileTimeEpochDiff100ns) * 100)
}
