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

// AuthResp is returned on OpAuth (0x01).
type AuthResp struct {
	BaseResp
	SessionID   string `json:"session_id,omitempty"`
	UserID      int64  `json:"user_id,omitempty"`
	ShareID     int64  `json:"share_id,omitempty"`
	AccessLevel string `json:"access_level,omitempty"`
	QuotaBytes  int64  `json:"quota_bytes,omitempty"`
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

// ReadDirReq is sent on OpReadDir (0x11) with pagination support for large directories.
type ReadDirReq struct {
	RelPath string `json:"rel_path"`
	Offset  int    `json:"offset"`
	Limit   int    `json:"limit"`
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
}

// OpenCreateResp is returned on OpOpenCreate (0x20).
type OpenCreateResp struct {
	BaseResp
	HandleID uint64    `json:"handle_id"`
	Attr     AttrEntry `json:"attr"`
}

// CloseReq is sent on OpClose (0x21).
type CloseReq struct {
	HandleID uint64 `json:"handle_id"`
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

// SetTimesReq is sent on OpSetTimes (0x28).
type SetTimesReq struct {
	RelPath        string `json:"rel_path"`
	HandleID       uint64 `json:"handle_id,omitempty"`
	CreationTimeNs int64  `json:"creation_time_ns"`
	AccessTimeNs   int64  `json:"access_time_ns"`
	ModifyTimeNs   int64  `json:"modify_time_ns"`
	Attributes     uint32 `json:"attributes"`
	SetAttributes  bool   `json:"set_attributes"`
}

// SetTimesResp is returned on OpSetTimes (0x28).
type SetTimesResp struct {
	BaseResp
}

// HandleRevokedPush is pushed from server to client on OpHandleRevoked (0xF0).
type HandleRevokedPush struct {
	HandleID uint64 `json:"handle_id"`
	RelPath  string `json:"rel_path"`
	Reason   string `json:"reason"`
}
