package protocol

// ErrCode represents cross-layer canonical error codes between Windows NTFS APIs and WinFsp/FUSE.
type ErrCode uint32

const (
	ErrOK               ErrCode = 0
	ErrAuthFailed       ErrCode = 1
	ErrPermissionDenied ErrCode = 2
	ErrReadOnlyShare    ErrCode = 3
	ErrNotFound         ErrCode = 4
	ErrAlreadyExists    ErrCode = 5
	ErrSharingViolation ErrCode = 6
	ErrNotDir           ErrCode = 7
	ErrIsDir            ErrCode = 8
	ErrDirNotEmpty      ErrCode = 9
	ErrDiskFull         ErrCode = 10
	ErrInvalidHandle    ErrCode = 11
	ErrHandleRevoked    ErrCode = 12
	ErrInvalidPath      ErrCode = 13
	ErrInvalidArg       ErrCode = 14
	ErrNotSupported     ErrCode = 15
	ErrIO               ErrCode = 16
)

// Windows access, share mode, creation disposition, and file attribute constants
// kept platform-neutral in shared/protocol for consistent client-server marshaling.
const (
	AccessGenericRead  uint32 = 0x80000000
	AccessGenericWrite uint32 = 0x40000000
	AccessDelete       uint32 = 0x00010000

	ShareRead   uint32 = 0x00000001
	ShareWrite  uint32 = 0x00000002
	ShareDelete uint32 = 0x00000004

	CreateNew        uint32 = 1
	CreateAlways     uint32 = 2
	OpenExisting     uint32 = 3
	OpenAlways       uint32 = 4
	TruncateExisting uint32 = 5

	FileAttrReadonly  uint32 = 0x00000001
	FileAttrHidden    uint32 = 0x00000002
	FileAttrSystem    uint32 = 0x00000004
	FileAttrDirectory uint32 = 0x00000010
	FileAttrArchive   uint32 = 0x00000020
	FileAttrNormal    uint32 = 0x00000080
)

// AccessLevel values as specified in SPEC section 1 & 7.
const (
	AccessLevelReadWrite = "read_write"
	AccessLevelReadOnly  = "read_only"
	AccessLevelDeny      = "deny"
)
