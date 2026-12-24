package protocol

// BaseResp is embedded in JSON control/metadata responses.
type BaseResp struct {
	Code    ErrCode `json:"code"`
	Message string  `json:"message,omitempty"`
}

// AuthReq is sent on OpAuth (0x01).
type AuthReq struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	ClientHostname string `json:"client_hostname"`
	ShareName      string `json:"share_name"`
}

// Server capability bits negotiated in AuthResp.ServerCaps while keeping ProtocolVersion = 0x01.
const (
	ServerCapCanonicalPath     uint32 = 1 << 0
	ServerCapNativeOpenFlags   uint32 = 1 << 1
	ServerCapBasicInfoByHandle uint32 = 1 << 2
	ServerCapCleanupDelete     uint32 = 1 << 3
	ServerCapReadDirPattern    uint32 = 1 << 4
	ServerCapReadDirFileID     uint32 = 1 << 5
)

// Native Win32 open flags carried in OpenCreateReq.OpenFlags.
const (
	OpenFlagBackupSemantics  uint32 = 1 << 0
	OpenFlagDirectoryOnly    uint32 = 1 << 1
	OpenFlagNonDirectoryOnly uint32 = 1 << 2
	OpenFlagDeleteOnClose    uint32 = 1 << 3
)

// OpenAction values returned in OpenCreateResp.OpenAction.
const (
	OpenActionUnknown     uint32 = 0
	OpenActionCreated     uint32 = 1
	OpenActionOpened      uint32 = 2
	OpenActionOverwritten uint32 = 3
)

// PreserveTimeMask bits for SetTimesReq (NT -1 freeze semantics: keep timestamp untouched).
const (
	PreserveCreationTime uint32 = 1 << 0
	PreserveAccessTime   uint32 = 1 << 1
	PreserveModifyTime   uint32 = 1 << 2
	PreserveChangeTime   uint32 = 1 << 3
)

// CleanupFlags mirrors WinFsp FspCleanup* flags passed optionally on OpClose.
const (
	CleanupFlagDelete            uint32 = 0x01
	CleanupFlagSetAllocationSize uint32 = 0x02
	CleanupFlagSetArchiveBit     uint32 = 0x10
	CleanupFlagSetLastAccessTime uint32 = 0x20
	CleanupFlagSetLastWriteTime  uint32 = 0x40
	CleanupFlagSetChangeTime     uint32 = 0x80
)

// AuthResp is returned on OpAuth (0x01).
type AuthResp struct {
	BaseResp
	SessionID   string `json:"session_id,omitempty"`
	UserID      int64  `json:"user_id,omitempty"`
	ShareID     int64  `json:"share_id,omitempty"`
	Role        string `json:"role,omitempty"`
	AccessLevel string `json:"access_level,omitempty"`
	QuotaBytes  int64  `json:"quota_bytes,omitempty"`
	ServerCaps  uint32 `json:"server_caps,omitempty"`
}

// HeartbeatReq is sent every 10s on OpHeartbeat (0x02).
type HeartbeatReq struct {
	ClientTimeUnixMs int64 `json:"client_time_unix_ms"`
}

// HeartbeatResp is returned on OpHeartbeat (0x02).
type HeartbeatResp struct {
	BaseResp
	ServerTimeUnixMs int64 `json:"server_time_unix_ms"`
}

// StatFSReq is sent on OpStatFS (0x03).
type StatFSReq struct{}

// StatFSResp is returned on OpStatFS (0x03).
type StatFSResp struct {
	BaseResp
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
}

// AttrEntry describes file or directory metadata on NTFS.
type AttrEntry struct {
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	Attributes     uint32 `json:"attributes"`
	IsDir          bool   `json:"is_dir"`
	CreationTimeNs int64  `json:"creation_time_ns"`
	AccessTimeNs   int64  `json:"access_time_ns"`
	ModifyTimeNs   int64  `json:"modify_time_ns"`
	ChangeTimeNs   int64  `json:"change_time_ns,omitempty"`
	AllocationSize int64  `json:"allocation_size,omitempty"`
	IndexNumber    uint64 `json:"index_number,omitempty"`
}

// GetAttrReq is sent on OpGetAttr (0x10).
type GetAttrReq struct {
	RelPath  string `json:"rel_path"`
	HandleID uint64 `json:"handle_id,omitempty"`
}

// GetAttrResp is returned on OpGetAttr (0x10).
type GetAttrResp struct {
	BaseResp
	Attr AttrEntry `json:"attr"`
}

// ReadDirReq is sent on OpReadDir (0x11) with pagination, optional pattern pushdown, and handle-based bulk enumeration.
type ReadDirReq struct {
	RelPath       string `json:"rel_path"`
	Offset        int    `json:"offset"`
	Limit         int    `json:"limit"`
	Pattern       string `json:"pattern,omitempty"`
	HandleID      uint64 `json:"handle_id,omitempty"`
	Restart       bool   `json:"restart,omitempty"`
	IncludeFileID bool   `json:"include_file_id,omitempty"`
}

// ReadDirResp is returned on OpReadDir (0x11).
type ReadDirResp struct {
	BaseResp
	Entries    []AttrEntry `json:"entries"`
	HasMore    bool        `json:"has_more"`
	NextOffset int         `json:"next_offset"`
}

// MkdirRmdirReq is sent on OpMkdirRmdir (0x12).
type MkdirRmdirReq struct {
	RelPath string `json:"rel_path"`
	IsRmdir bool   `json:"is_rmdir"`
}

// MkdirRmdirResp is returned on OpMkdirRmdir (0x12).
type MkdirRmdirResp struct {
	BaseResp
}

// OpenCreateReq is sent on OpOpenCreate (0x20), forwarding Windows CreateFileW flags.
type OpenCreateReq struct {
	RelPath             string `json:"rel_path"`
	DesiredAccess       uint32 `json:"desired_access"`
	ShareMode           uint32 `json:"share_mode"`
	CreationDisposition uint32 `json:"creation_disposition"`
	Attributes          uint32 `json:"attributes"`
	OpenFlags           uint32 `json:"open_flags,omitempty"`
	AllocationSize      int64  `json:"allocation_size,omitempty"`
}

// OpenCreateResp is returned on OpOpenCreate (0x20).
type OpenCreateResp struct {
	BaseResp
	HandleID         uint64    `json:"handle_id"`
	Attr             AttrEntry `json:"attr"`
	CanonicalRelPath string    `json:"canonical_rel_path,omitempty"`
	OpenAction       uint32    `json:"open_action,omitempty"`
}

// CloseReq is sent on OpClose (0x21).
type CloseReq struct {
	HandleID      uint64 `json:"handle_id"`
	DeleteOnClose bool   `json:"delete_on_close,omitempty"`
	CleanupFlags  uint32 `json:"cleanup_flags,omitempty"`
}

// CloseResp is returned on OpClose (0x21).
type CloseResp struct {
	BaseResp
}

// FlushReq is sent on OpFlush (0x24).
type FlushReq struct {
	HandleID uint64 `json:"handle_id"`
}

// FlushResp is returned on OpFlush (0x24).
type FlushResp struct {
	BaseResp
}

// TruncateReq is sent on OpTruncate (0x25).
type TruncateReq struct {
	RelPath  string `json:"rel_path"`
	HandleID uint64 `json:"handle_id,omitempty"`
	Size     int64  `json:"size"`
}

// TruncateResp is returned on OpTruncate (0x25).
type TruncateResp struct {
	BaseResp
}

// RenameReq is sent on OpRename (0x26).
type RenameReq struct {
	OldPath         string `json:"old_path"`
	NewPath         string `json:"new_path"`
	ReplaceExisting bool   `json:"replace_existing"`
	HandleID        uint64 `json:"handle_id,omitempty"`
}

// RenameResp is returned on OpRename (0x26).
type RenameResp struct {
	BaseResp
}

// UnlinkReq is sent on OpUnlink (0x27).
type UnlinkReq struct {
	RelPath string `json:"rel_path"`
}

// UnlinkResp is returned on OpUnlink (0x27).
type UnlinkResp struct {
	BaseResp
}

// SetTimesReq is sent on OpSetTimes (0x28), upgraded to carry FileBasicInfo semantics.
type SetTimesReq struct {
	RelPath          string `json:"rel_path"`
	HandleID         uint64 `json:"handle_id,omitempty"`
	CreationTimeNs   int64  `json:"creation_time_ns"`
	AccessTimeNs     int64  `json:"access_time_ns"`
	ModifyTimeNs     int64  `json:"modify_time_ns"`
	ChangeTimeNs     int64  `json:"change_time_ns,omitempty"`
	PreserveTimeMask uint32 `json:"preserve_time_mask,omitempty"`
	Attributes       uint32 `json:"attributes"`
	SetAttributes    bool   `json:"set_attributes"`
	ReturnAttr       bool   `json:"return_attr,omitempty"`
}

// SetTimesResp is returned on OpSetTimes (0x28).
type SetTimesResp struct {
	BaseResp
	Attr *AttrEntry `json:"attr,omitempty"`
}

// SetDeleteReq is sent on OpSetDelete (0x29) for two-phase Windows delete disposition checks and toggles.
type SetDeleteReq struct {
	HandleID   uint64 `json:"handle_id,omitempty"`
	RelPath    string `json:"rel_path"`
	DeleteFile bool   `json:"delete_file"`
	CheckOnly  bool   `json:"check_only,omitempty"`
}

// SetDeleteResp is returned on OpSetDelete (0x29).
type SetDeleteResp struct {
	BaseResp
}

// HandleRevokedPush is pushed from server to client on OpHandleRevoked (0xF0).
type HandleRevokedPush struct {
	HandleID uint64 `json:"handle_id"`
	RelPath  string `json:"rel_path"`
	Reason   string `json:"reason"`
}

// LockConflictNotifyPush is pushed on OpLockConflictNotify (0xF1) to both holder and requester + host tray.
type LockConflictNotifyPush struct {
	ShareName        string `json:"share_name"`
	RelPath          string `json:"rel_path"`
	ConflictType     string `json:"conflict_type"` // "NETWORK" | "LOCAL_HOST"
	HandleID         uint64 `json:"handle_id,omitempty"`
	HolderUser       string `json:"holder_user,omitempty"`
	HolderIP         string `json:"holder_ip,omitempty"`
	HolderHost       string `json:"holder_host,omitempty"`
	RequesterUser    string `json:"requester_user"`
	RequesterIP      string `json:"requester_ip"`
	RequesterHost    string `json:"requester_host"`
	LocalProcessName string `json:"local_process_name,omitempty"`
	LocalPID         uint32 `json:"local_pid,omitempty"`
	Timestamp        int64  `json:"timestamp"`
}

// ListLocksReq is sent on OpListLocks (0x30) by an admin client.
type ListLocksReq struct {
	RelPath string `json:"rel_path,omitempty"`
}

// LockHandleInfo describes a currently open network file handle.
type LockHandleInfo struct {
	HandleID       uint64 `json:"handle_id"`
	SessionID      string `json:"session_id"`
	Username       string `json:"username"`
	ClientIP       string `json:"client_ip"`
	ClientHostname string `json:"client_hostname"`
	ShareName      string `json:"share_name"`
	RelPath        string `json:"rel_path"`
	AccessMode     string `json:"access_mode"`
	OpenedAtUnix   int64  `json:"opened_at_unix"`
	DurationSec    int64  `json:"duration_sec"`
}

// HostLockInfo describes a local host process locking a file (read-only Restart Manager result).
type HostLockInfo struct {
	PID         uint32 `json:"pid"`
	AppName     string `json:"app_name"`
	ServiceName string `json:"service_name,omitempty"`
	AppType     string `json:"app_type"`
}

// ListLocksResp is returned on OpListLocks (0x30).
type ListLocksResp struct {
	BaseResp
	Handles   []LockHandleInfo `json:"handles"`
	HostLocks []HostLockInfo   `json:"host_locks,omitempty"`
}

// ForceUnlockReq is sent on OpForceUnlock (0x31) by an admin client.
type ForceUnlockReq struct {
	HandleID uint64 `json:"handle_id"`
}

// ForceUnlockResp is returned on OpForceUnlock (0x31).
type ForceUnlockResp struct {
	BaseResp
	RelPath    string `json:"rel_path,omitempty"`
	TargetUser string `json:"target_user,omitempty"`
}
