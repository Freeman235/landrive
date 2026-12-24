//go:build windows

package winfspnative

// HostOptions configures a mounted WinFsp native filesystem instance.
type HostOptions struct {
	VolumeName          string
	VolumePrefix        string // e.g. `\landrive\NAS`; empty for local disk (WinFsp.Disk)
	FileSystemName      string // defaults to "NTFS"
	ReadOnly            bool
	FileInfoTimeoutMs   uint32
	DirInfoTimeoutMs    uint32
	VolumeInfoTimeoutMs uint32
	SecurityTimeoutMs   uint32
	ThreadCount         uint32
	CaseSensitive       bool
	SupportsPosixDelete bool
	OnStopped           func(normally bool)
}

// DirEntry represents a single entry returned by a NativeFS during ReadDirectory or GetDirInfoByName.
type DirEntry struct {
	Name string
	Info FileInfo
}

// NativeFS is the pure-Go interface mapped directly onto WinFsp's native FSP_FILE_SYSTEM_INTERFACE.
// All file names passed in are Windows backslash paths relative to the volume root (e.g. `\Dir\File.txt` or `\`).
type NativeFS interface {
	GetVolumeInfo(vi *VolumeInfo) NTSTATUS
	GetSecurityByName(fileName string, pFileAttrs *uint32, sdBuf uintptr, pSDSize uintptr) NTSTATUS
	Create(fileName string, createOptions, grantedAccess, fileAttrs uint32, allocationSize uint64, openInfo *OpenFileInfo) (ctx interface{}, status NTSTATUS)
	Open(fileName string, createOptions, grantedAccess uint32, openInfo *OpenFileInfo) (ctx interface{}, status NTSTATUS)
	Overwrite(ctx interface{}, fileAttrs uint32, replaceAttrs bool, allocationSize uint64, fi *FileInfo) NTSTATUS
	Cleanup(ctx interface{}, fileName string, flags uint32)
	Close(ctx interface{})
	Read(ctx interface{}, buf []byte, offset uint64) (bytesRead uint32, status NTSTATUS)
	Write(ctx interface{}, buf []byte, offset uint64, writeToEOF, constrainedIO bool, fi *FileInfo) (bytesWritten uint32, status NTSTATUS)
	Flush(ctx interface{}, fi *FileInfo) NTSTATUS
	GetFileInfo(ctx interface{}, fi *FileInfo) NTSTATUS
	SetBasicInfo(ctx interface{}, fileAttrs uint32, ctime, atime, mtime, chgTime uint64, fi *FileInfo) NTSTATUS
	SetFileSize(ctx interface{}, newSize uint64, setAllocationSize bool, fi *FileInfo) NTSTATUS
	CanDelete(ctx interface{}, fileName string) NTSTATUS
	SetDelete(ctx interface{}, fileName string, deleteFile bool) NTSTATUS
	Rename(ctx interface{}, fileName, newFileName string, replaceIfExists bool) NTSTATUS
	GetSecurity(ctx interface{}, sdBuf uintptr, pSDSize uintptr) NTSTATUS
	GetDirInfoByName(ctx interface{}, fileName string) (DirEntry, NTSTATUS)
	ReadDirectory(ctx interface{}, pattern, marker string, addFn func(name string, fi FileInfo) bool) NTSTATUS
}
