//go:build windows

package winfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

type cachedRealRoot struct {
	realRoot  string
	expiresAt time.Time
}

const realRootCacheTTL = 60 * time.Second

var (
	modkernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procCreateFileW         = modkernel32.NewProc("CreateFileW")
	procSetFilePointerEx    = modkernel32.NewProc("SetFilePointerEx")
	procSetFileInfoByHandle = modkernel32.NewProc("SetFileInformationByHandle")
	procGetFileInfoByHandle = modkernel32.NewProc("GetFileInformationByHandleEx")
	procFindFirstFileExW    = modkernel32.NewProc("FindFirstFileExW")

	usageCacheMu sync.Mutex
	usageCache   = make(map[string]*cachedDirUsage)

	realRootMu    sync.RWMutex
	realRootCache = make(map[string]cachedRealRoot)
)

const (
	fileBasicInfoClass               = 0  // FILE_INFO_BY_HANDLE_CLASS::FileBasicInfo
	fileStandardInfoClass            = 1  // FILE_INFO_BY_HANDLE_CLASS::FileStandardInfo
	fileDispositionInfoClass         = 4  // FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfo
	fileAllocationInfoClass          = 5  // FILE_INFO_BY_HANDLE_CLASS::FileAllocationInfo
	fileEndOfFileInfoClass           = 6  // FILE_INFO_BY_HANDLE_CLASS::FileEndOfFileInfo
	fileIdBothDirectoryInfoClass     = 10 // FILE_INFO_BY_HANDLE_CLASS::FileIdBothDirectoryInfo
	fileIdBothDirRestartInfoClass    = 11 // FILE_INFO_BY_HANDLE_CLASS::FileIdBothDirectoryRestartInfo
	fileDispositionInfoExClass       = 21 // FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfoEx
	fileDispositionFlagDelete        = 0x00000001
	fileDispositionFlagPosixSemantic = 0x00000002
	fileAttrCreateMask               = 0x00007FFF
	findExInfoBasic                  = 1 // FINDEX_INFO_LEVELS::FindExInfoBasic
	findExSearchNameMatch            = 0 // FINDEX_SEARCH_OPS::FindExSearchNameMatch
	findFirstExLargeFetch            = 2 // FIND_FIRST_EX_LARGE_FETCH
)

type fileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	Reserved       uint32
}

type fileStandardInfo struct {
	AllocationSize int64
	EndOfFile      int64
	NumberOfLinks  uint32
	DeletePending  uint8
	Directory      uint8
	Reserved       uint16
}

type fileAllocationInfo struct {
	AllocationSize int64
}

type fileDispositionInfo struct {
	DeleteFile uint8
}

type fileDispositionInfoEx struct {
	Flags uint32
}

type fileEndOfFileInfo struct {
	EndOfFile int64
}

type cachedDirUsage struct {
	usedBytes uint64
	updatedAt time.Time
	inFlight  bool
	doneCh    chan struct{}
}

// InvalidateRealRootCache clears cached symlink resolution for a host share root (e.g. after share path edit).
func InvalidateRealRootCache(hostRoot string) {
	realRootMu.Lock()
	if strings.TrimSpace(hostRoot) == "" {
		realRootCache = make(map[string]cachedRealRoot)
	} else if abs, err := filepath.Abs(filepath.Clean(hostRoot)); err == nil {
		delete(realRootCache, abs)
	}
	realRootMu.Unlock()
}

func getCachedRealRoot(absRoot string) string {
	now := time.Now()
	realRootMu.RLock()
	if v, ok := realRootCache[absRoot]; ok && now.Before(v.expiresAt) {
		realRootMu.RUnlock()
		return v.realRoot
	}
	realRootMu.RUnlock()

	realRoot := absRoot
	if evalRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		realRoot = evalRoot
	}
	realRootMu.Lock()
	realRootCache[absRoot] = cachedRealRoot{
		realRoot:  realRoot,
		expiresAt: now.Add(realRootCacheTTL),
	}
	realRootMu.Unlock()
	return realRoot
}

func normalizeExtendedWinPath(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// VerifyAndNormalizeHandle verifies that an already-opened handle resides inside shareRoot
// (via GetFinalPathNameByHandleW) and returns its true-case canonical relative POSIX path ("/" or "/Dir/File.ext").
func VerifyAndNormalizeHandle(h windows.Handle, shareRoot string) (string, protocol.ErrCode) {
	if h == 0 || h == windows.InvalidHandle {
		return "", protocol.ErrInvalidArg
	}
	if strings.TrimSpace(shareRoot) == "" {
		return "", protocol.ErrInvalidPath
	}
	absRoot, err := filepath.Abs(filepath.Clean(shareRoot))
	if err != nil {
		return "", protocol.ErrInvalidPath
	}
	realRoot := getCachedRealRoot(absRoot)

	buf := make([]uint16, 512)
	const fileNameNormalized = 0x0
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized)
		if err != nil || n == 0 {
			return "", protocol.ErrPermissionDenied
		}
		if n < uint32(len(buf)) {
			finalPath := filepath.Clean(normalizeExtendedWinPath(windows.UTF16ToString(buf[:n])))
			if !isWithinRoot(realRoot, finalPath) {
				return "", protocol.ErrPermissionDenied
			}
			rel, rErr := filepath.Rel(realRoot, finalPath)
			if rErr != nil || rel == "." || rel == "" {
				return "/", protocol.ErrOK
			}
			return "/" + strings.ReplaceAll(rel, `\`, "/"), protocol.ErrOK
		}
		if n > 32768 {
			return "", protocol.ErrPermissionDenied
		}
		buf = make([]uint16, n+1)
	}
}

// VerifyHandleWithinRoot queries the kernel for the canonical final path of an already-opened handle
// (via GetFinalPathNameByHandleW) and confirms it resides inside shareRoot, closing symlink/junction TOCTOU races.
func VerifyHandleWithinRoot(h windows.Handle, shareRoot string) protocol.ErrCode {
	_, code := VerifyAndNormalizeHandle(h, shareRoot)
	return code
}

// ResolveSafePath normalizes relPath under hostRoot and prevents ".." traversal or symlink escape (SPEC 5.1.4).
func ResolveSafePath(hostRoot, relPath string) (string, protocol.ErrCode) {
	if strings.TrimSpace(hostRoot) == "" {
		return "", protocol.ErrInvalidPath
	}
	absRoot, err := filepath.Abs(filepath.Clean(hostRoot))
	if err != nil {
		return "", protocol.ErrInvalidPath
	}

	cleanedRel := strings.ReplaceAll(relPath, "/", `\`)
	cleanedRel = strings.TrimLeft(cleanedRel, `\`)
	// Reject alternate data streams or drive-letter injection in relative paths.
	if strings.Contains(cleanedRel, ":") {
		return "", protocol.ErrInvalidPath
	}

	var candidate string
	if cleanedRel == "" || cleanedRel == "." {
		candidate = absRoot
	} else {
		candidate = filepath.Clean(filepath.Join(absRoot, cleanedRel))
	}

	if !isWithinRoot(absRoot, candidate) {
		return "", protocol.ErrPermissionDenied
	}

	if candidate == absRoot {
		return candidate, protocol.ErrOK
	}

	// Fast-path check: inspect Win32 attributes along components; only invoke expensive EvalSymlinks if a reparse point exists.
	hasReparse := false
	cur := candidate
	for len(cur) > len(absRoot) {
		if pPtr, pErr := toExtendedPath(cur); pErr == nil {
			if attrs, aErr := windows.GetFileAttributes(pPtr); aErr == nil {
				if (attrs & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
					hasReparse = true
					break
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if hasReparse {
		realRoot := getCachedRealRoot(absRoot)
		check := candidate
		for {
			if _, statErr := os.Lstat(check); statErr == nil {
				resolved, evalErr := filepath.EvalSymlinks(check)
				if evalErr != nil {
					return "", protocol.ErrPermissionDenied
				}
				if !isWithinRoot(realRoot, resolved) {
					return "", protocol.ErrPermissionDenied
				}
				break
			}
			parent := filepath.Dir(check)
			if parent == check || !isWithinRoot(absRoot, parent) {
				break
			}
			check = parent
		}
	}

	return candidate, protocol.ErrOK
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	low := strings.ToLower(rel)
	return low != ".." && !strings.HasPrefix(low, `..\`)
}

func toExtendedPath(p string) (*uint16, error) {
	if strings.HasPrefix(p, `\\?\`) {
		return windows.UTF16PtrFromString(p)
	}
	if strings.HasPrefix(p, `\\`) {
		return windows.UTF16PtrFromString(`\\?\UNC\` + strings.TrimPrefix(p, `\\`))
	}
	return windows.UTF16PtrFromString(`\\?\` + p)
}

// OpenFilePassthrough invokes Windows CreateFileW directly, forwarding DesiredAccess and ShareMode (SPEC 5.1.2).
func OpenFilePassthrough(fullPath string, desiredAccess, shareMode, creationDisposition, attrs uint32) (windows.Handle, protocol.AttrEntry, protocol.ErrCode) {
	h, attr, _, code := OpenFilePassthroughEx(fullPath, desiredAccess, shareMode, creationDisposition, attrs, 0, 0)
	return h, attr, code
}

// OpenFilePassthroughEx invokes CreateFileW with attribute mask sanitization, optional directory/backup flags,
// OpenAction reporting, and optional AllocationSize preallocation for newly created files.
func OpenFilePassthroughEx(fullPath string, desiredAccess, shareMode, creationDisposition, attrs, openFlags uint32, allocationSize int64) (windows.Handle, protocol.AttrEntry, uint32, protocol.ErrCode) {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, protocol.ErrInvalidPath
	}
	// Strictly strip FILE_FLAG_* bits so clients cannot inject arbitrary kernel flags via Attributes.
	flagsAndAttrs := attrs & fileAttrCreateMask
	if flagsAndAttrs == 0 {
		flagsAndAttrs = windows.FILE_ATTRIBUTE_NORMAL
	}
	if (openFlags&protocol.OpenFlagBackupSemantics) != 0 || (openFlags&protocol.OpenFlagDirectoryOnly) != 0 {
		flagsAndAttrs |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}

	// Strictly strip ACCESS_SYSTEM_SECURITY (0x01000000) so unprivileged clients cannot fail with ERROR_PRIVILEGE_NOT_HELD.
	desiredAccess &^= 0x01000000
	if desiredAccess == 0 {
		desiredAccess = 0x00020080 // READ_CONTROL | FILE_READ_ATTRIBUTES
	}
	r1, _, e1 := procCreateFileW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(desiredAccess),
		uintptr(shareMode),
		0,
		uintptr(creationDisposition),
		uintptr(flagsAndAttrs),
		0,
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle || h == 0 {
		if (openFlags&protocol.OpenFlagNonDirectoryOnly) != 0 && (openFlags&protocol.OpenFlagBackupSemantics) == 0 {
			if errno, ok := e1.(windows.Errno); ok && errno == windows.ERROR_ACCESS_DENIED {
				if fa, fErr := windows.GetFileAttributes(pathPtr); fErr == nil && (fa&windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
					return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, protocol.ErrIsDir
				}
			}
		}
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, MapWin32Error(e1)
	}

	alreadyExists := false
	if errno, ok := e1.(windows.Errno); ok && errno == windows.ERROR_ALREADY_EXISTS {
		alreadyExists = true
	}
	openAction := protocol.OpenActionOpened
	switch creationDisposition {
	case protocol.CreateNew:
		openAction = protocol.OpenActionCreated
	case protocol.OpenExisting:
		openAction = protocol.OpenActionOpened
	case protocol.TruncateExisting:
		openAction = protocol.OpenActionOverwritten
	case protocol.CreateAlways:
		if alreadyExists {
			openAction = protocol.OpenActionOverwritten
		} else {
			openAction = protocol.OpenActionCreated
		}
	case protocol.OpenAlways:
		if alreadyExists {
			openAction = protocol.OpenActionOpened
		} else {
			openAction = protocol.OpenActionCreated
		}
	}

	attr, code := GetAttrByHandle(h, filepath.Base(fullPath))
	if code != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, code
	}

	if (openFlags&protocol.OpenFlagDirectoryOnly) != 0 && !attr.IsDir {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, protocol.ErrNotDir
	}
	if (openFlags&protocol.OpenFlagNonDirectoryOnly) != 0 && attr.IsDir {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.OpenActionUnknown, protocol.ErrIsDir
	}

	if openAction == protocol.OpenActionCreated && !attr.IsDir && allocationSize > 0 {
		if SetAllocationSizeByHandle(h, allocationSize) == protocol.ErrOK {
			attr.AllocationSize = allocationSize
		}
	}
	return h, attr, openAction, protocol.ErrOK
}

// SetAllocationSizeByHandle preallocates disk space on an open file handle via FileAllocationInfo (class 5).
func SetAllocationSizeByHandle(h windows.Handle, allocSize int64) protocol.ErrCode {
	if allocSize < 0 {
		return protocol.ErrInvalidArg
	}
	if procSetFileInfoByHandle.Find() != nil {
		return protocol.ErrNotSupported
	}
	info := fileAllocationInfo{AllocationSize: allocSize}
	r1, _, e1 := procSetFileInfoByHandle.Call(
		uintptr(h),
		uintptr(fileAllocationInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		return MapWin32Error(e1)
	}
	return protocol.ErrOK
}

// GetAttr queries NTFS file/directory metadata via GetFileAttributesExW.
func GetAttr(fullPath string) (protocol.AttrEntry, protocol.ErrCode) {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return protocol.AttrEntry{}, protocol.ErrInvalidPath
	}
	var data windows.Win32FileAttributeData
	if err := windows.GetFileAttributesEx(pathPtr, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&data))); err != nil {
		return protocol.AttrEntry{}, MapWin32Error(err)
	}
	size := int64(uint64(data.FileSizeHigh)<<32 | uint64(data.FileSizeLow))
	isDir := (data.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	if isDir {
		size = 0
	}
	return protocol.AttrEntry{
		Name:           filepath.Base(fullPath),
		Size:           size,
		Attributes:     data.FileAttributes,
		IsDir:          isDir,
		CreationTimeNs: data.CreationTime.Nanoseconds(),
		AccessTimeNs:   data.LastAccessTime.Nanoseconds(),
		ModifyTimeNs:   data.LastWriteTime.Nanoseconds(),
	}, protocol.ErrOK
}

// GetAttrByHandle queries NTFS metadata from an open Windows handle, including IndexNumber, AllocationSize, and ChangeTimeNs.
func GetAttrByHandle(h windows.Handle, name string) (protocol.AttrEntry, protocol.ErrCode) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return protocol.AttrEntry{}, MapWin32Error(err)
	}
	size := int64(uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow))
	isDir := (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	if isDir {
		size = 0
	}
	entry := protocol.AttrEntry{
		Name:           name,
		Size:           size,
		Attributes:     info.FileAttributes,
		IsDir:          isDir,
		CreationTimeNs: info.CreationTime.Nanoseconds(),
		AccessTimeNs:   info.LastAccessTime.Nanoseconds(),
		ModifyTimeNs:   info.LastWriteTime.Nanoseconds(),
		IndexNumber:    uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
	}
	if procGetFileInfoByHandle.Find() == nil {
		if !isDir {
			var std fileStandardInfo
			r1, _, _ := procGetFileInfoByHandle.Call(
				uintptr(h),
				uintptr(fileStandardInfoClass),
				uintptr(unsafe.Pointer(&std)),
				unsafe.Sizeof(std),
			)
			if r1 != 0 {
				entry.AllocationSize = std.AllocationSize
			}
		}
		var basic fileBasicInfo
		r1, _, _ := procGetFileInfoByHandle.Call(
			uintptr(h),
			uintptr(fileBasicInfoClass),
			uintptr(unsafe.Pointer(&basic)),
			unsafe.Sizeof(basic),
		)
		if r1 != 0 && basic.ChangeTime > 0 {
			entry.ChangeTimeNs = filetimeInt64ToUnixNs(basic.ChangeTime)
		}
	}
	return entry, protocol.ErrOK
}

func filetimeInt64ToUnixNs(ft int64) int64 {
	if ft <= 0 {
		return 0
	}
	const epochDiff100ns = 116444736000000000
	return (ft - epochDiff100ns) * 100
}

func unixNsToFiletimeInt64(ns int64) int64 {
	if ns <= 0 {
		return 0
	}
	ft := windows.NsecToFiletime(ns)
	return int64(uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime))
}

// ValidateDirPattern validates a single-level directory search pattern, blocking path traversal characters.
func ValidateDirPattern(pat string) (string, bool) {
	pat = strings.TrimSpace(pat)
	if pat == "" || pat == "*" {
		return "*", true
	}
	if strings.ContainsAny(pat, `\/:`+"\x00") || strings.Contains(pat, "..") {
		return "", false
	}
	return pat, true
}

// findFirstFileFast uses FindFirstFileExW with FindExInfoBasic + FIND_FIRST_EX_LARGE_FETCH
// to skip 8.3 short-name queries and accelerate large NTFS directory enumeration.
func findFirstFileFast(patPtr *uint16, fd *windows.Win32finddata) (windows.Handle, error) {
	if procFindFirstFileExW.Find() == nil {
		r1, _, e1 := procFindFirstFileExW.Call(
			uintptr(unsafe.Pointer(patPtr)),
			uintptr(findExInfoBasic),
			uintptr(unsafe.Pointer(fd)),
			uintptr(findExSearchNameMatch),
			0,
			uintptr(findFirstExLargeFetch),
		)
		if windows.Handle(r1) != windows.InvalidHandle {
			return windows.Handle(r1), nil
		}
		if errors.Is(e1, windows.ERROR_FILE_NOT_FOUND) || errors.Is(e1, windows.ERROR_PATH_NOT_FOUND) || errors.Is(e1, windows.ERROR_ACCESS_DENIED) {
			return windows.InvalidHandle, e1
		}
	}
	return windows.FindFirstFile(patPtr, fd)
}

// ReadDirPaged enumerates directory entries via FindFirstFileExW/FindNextFileW with pagination support.
func ReadDirPaged(fullPath string, offset, limit int) ([]protocol.AttrEntry, bool, int, protocol.ErrCode) {
	return ReadDirPagedWithPattern(fullPath, "*", offset, limit)
}

// ReadDirPagedWithPattern pushes a validated single-level wildcard pattern down to FindFirstFileExW.
func ReadDirPagedWithPattern(fullPath, searchPattern string, offset, limit int) ([]protocol.AttrEntry, bool, int, protocol.ErrCode) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 2000 {
		limit = 1000
	}
	validPat, ok := ValidateDirPattern(searchPattern)
	if !ok {
		return nil, false, 0, protocol.ErrInvalidPath
	}

	pattern := strings.TrimRight(fullPath, `\`) + `\` + validPat
	patPtr, err := toExtendedPath(pattern)
	if err != nil {
		return nil, false, 0, protocol.ErrInvalidPath
	}

	var fd windows.Win32finddata
	findHandle, err := findFirstFileFast(patPtr, &fd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return []protocol.AttrEntry{}, false, offset, protocol.ErrOK
		}
		return nil, false, 0, MapWin32Error(err)
	}
	defer windows.FindClose(findHandle)

	entries := make([]protocol.AttrEntry, 0, 64)
	idx := 0
	hasMore := false

	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if name != "." && name != ".." {
			if idx >= offset {
				if len(entries) >= limit {
					hasMore = true
					break
				}
				size := int64(uint64(fd.FileSizeHigh)<<32 | uint64(fd.FileSizeLow))
				isDir := (fd.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
				if isDir {
					size = 0
				}
				entries = append(entries, protocol.AttrEntry{
					Name:           name,
					Size:           size,
					Attributes:     fd.FileAttributes,
					IsDir:          isDir,
					CreationTimeNs: fd.CreationTime.Nanoseconds(),
					AccessTimeNs:   fd.LastAccessTime.Nanoseconds(),
					ModifyTimeNs:   fd.LastWriteTime.Nanoseconds(),
				})
			}
			idx++
		}

		if err := windows.FindNextFile(findHandle, &fd); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return nil, false, 0, MapWin32Error(err)
		}
	}

	return entries, hasMore, offset + len(entries), protocol.ErrOK
}

// ReadDirByHandle streams directory entries directly from an open directory handle using a 64KB buffer
// and GetFileInformationByHandleEx(FileIdBothDirectoryInfo), eliminating O(N^2) paging rescans.
func ReadDirByHandle(h windows.Handle, restart bool, limit int) ([]protocol.AttrEntry, bool, protocol.ErrCode) {
	if h == 0 || h == windows.InvalidHandle {
		return nil, false, protocol.ErrInvalidArg
	}
	if procGetFileInfoByHandle.Find() != nil {
		return nil, false, protocol.ErrNotSupported
	}
	if limit <= 0 || limit > 2000 {
		limit = 1000
	}

	buf := make([]byte, 64*1024)
	entries := make([]protocol.AttrEntry, 0, 128)
	first := restart

	for {
		infoClass := uintptr(fileIdBothDirectoryInfoClass)
		if first {
			infoClass = uintptr(fileIdBothDirRestartInfoClass)
			first = false
		}
		r1, _, e1 := procGetFileInfoByHandle.Call(
			uintptr(h),
			infoClass,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if r1 == 0 {
			if errors.Is(e1, windows.ERROR_NO_MORE_FILES) || errors.Is(e1, windows.ERROR_FILE_NOT_FOUND) {
				return entries, false, protocol.ErrOK
			}
			return nil, false, MapWin32Error(e1)
		}

		off := 0
		for {
			if off+104 > len(buf) {
				break
			}
			nextOff := *(*uint32)(unsafe.Pointer(&buf[off+0]))
			ctime := *(*int64)(unsafe.Pointer(&buf[off+8]))
			atime := *(*int64)(unsafe.Pointer(&buf[off+16]))
			mtime := *(*int64)(unsafe.Pointer(&buf[off+24]))
			chgTime := *(*int64)(unsafe.Pointer(&buf[off+32]))
			endOfFile := *(*int64)(unsafe.Pointer(&buf[off+40]))
			allocSize := *(*int64)(unsafe.Pointer(&buf[off+48]))
			attrs := *(*uint32)(unsafe.Pointer(&buf[off+56]))
			nameLenBytes := *(*uint32)(unsafe.Pointer(&buf[off+60]))
			fileID := *(*uint64)(unsafe.Pointer(&buf[off+96]))

			nameOff := off + 104
			if nameOff+int(nameLenBytes) <= len(buf) && nameLenBytes >= 2 {
				u16Len := int(nameLenBytes / 2)
				u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[nameOff])), u16Len)
				name := windows.UTF16ToString(u16)
				if name != "." && name != ".." {
					isDir := (attrs & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
					sz := endOfFile
					al := allocSize
					if isDir {
						sz = 0
						al = 0
					}
					entries = append(entries, protocol.AttrEntry{
						Name:           name,
						Size:           sz,
						Attributes:     attrs,
						IsDir:          isDir,
						CreationTimeNs: filetimeInt64ToUnixNs(ctime),
						AccessTimeNs:   filetimeInt64ToUnixNs(atime),
						ModifyTimeNs:   filetimeInt64ToUnixNs(mtime),
						ChangeTimeNs:   filetimeInt64ToUnixNs(chgTime),
						AllocationSize: al,
						IndexNumber:    fileID,
					})
				}
			}
			if nextOff == 0 {
				break
			}
			off += int(nextOff)
		}

		// Return full kernel batch without dropping entries; caller loops until hasMore == false.
		if len(entries) >= limit {
			return entries, true, protocol.ErrOK
		}
	}
}

// ReadAt reads len(buf) bytes from handle h at arbitrary 64-bit byte offset using Overlapped (thread-safe pread).
func ReadAt(h windows.Handle, buf []byte, offset int64) (int, protocol.ErrCode) {
	if offset < 0 {
		return 0, protocol.ErrInvalidArg
	}
	if len(buf) == 0 {
		return 0, protocol.ErrOK
	}
	var ov windows.Overlapped
	uoff := uint64(offset)
	ov.Offset = uint32(uoff)
	ov.OffsetHigh = uint32(uoff >> 32)

	var done uint32
	err := windows.ReadFile(h, buf, &done, &ov)
	if err != nil {
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return int(done), protocol.ErrOK
		}
		return int(done), MapWin32Error(err)
	}
	return int(done), protocol.ErrOK
}

// WriteAt writes data to handle h at arbitrary 64-bit byte offset using Overlapped (thread-safe pwrite).
func WriteAt(h windows.Handle, data []byte, offset int64) (uint32, protocol.ErrCode) {
	if offset < 0 {
		return 0, protocol.ErrInvalidArg
	}
	if len(data) == 0 {
		return 0, protocol.ErrOK
	}
	var ov windows.Overlapped
	uoff := uint64(offset)
	ov.Offset = uint32(uoff)
	ov.OffsetHigh = uint32(uoff >> 32)

	var written uint32
	if err := windows.WriteFile(h, data, &written, &ov); err != nil {
		return written, MapWin32Error(err)
	}
	return written, protocol.ErrOK
}

// Flush flushes OS buffers via FlushFileBuffers (SPEC 5.1.3).
func Flush(h windows.Handle) protocol.ErrCode {
	if err := windows.FlushFileBuffers(h); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// TruncateHandle resizes an open file handle atomically via SetFileInformationByHandle(FileEndOfFileInfo)
// without touching or racing against the handle's file pointer.
func TruncateHandle(h windows.Handle, size int64) protocol.ErrCode {
	if size < 0 {
		return protocol.ErrInvalidArg
	}
	if procSetFileInfoByHandle.Find() == nil {
		info := fileEndOfFileInfo{EndOfFile: size}
		r1, _, e1 := procSetFileInfoByHandle.Call(
			uintptr(h),
			uintptr(fileEndOfFileInfoClass),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if r1 != 0 {
			return protocol.ErrOK
		}
		if errno, ok := e1.(windows.Errno); ok && errno != windows.ERROR_NOT_SUPPORTED && errno != windows.ERROR_INVALID_FUNCTION {
			return MapWin32Error(e1)
		}
	}
	r1, _, e1 := procSetFilePointerEx.Call(uintptr(h), uintptr(size), 0, 0)
	if r1 == 0 {
		return MapWin32Error(e1)
	}
	if err := windows.SetEndOfFile(h); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// TruncatePath opens a file with write sharing and resizes it.
func TruncatePath(fullPath string, size int64) protocol.ErrCode {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return MapWin32Error(err)
	}
	defer windows.CloseHandle(h)
	return TruncateHandle(h, size)
}

// RenameAtomic calls MoveFileExW with MOVEFILE_REPLACE_EXISTING for Office/WPS atomic file saves (SPEC 5.1.3).
// For directories, MOVEFILE_REPLACE_EXISTING is omitted per Win32 MoveFileExW specification.
func RenameAtomic(oldFullPath, newFullPath string, replaceExisting bool) protocol.ErrCode {
	oldPtr, err := toExtendedPath(oldFullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	newPtr, err := toExtendedPath(newFullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	isDir := false
	if attrs, aErr := windows.GetFileAttributes(oldPtr); aErr == nil && (attrs&windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		isDir = true
	}
	flags := uint32(windows.MOVEFILE_COPY_ALLOWED)
	if replaceExisting && !isDir {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err := windows.MoveFileEx(oldPtr, newPtr, flags); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// Unlink deletes a file on NTFS.
func Unlink(fullPath string) protocol.ErrCode {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	if err := windows.DeleteFile(pathPtr); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// Mkdir creates a directory on NTFS.
func Mkdir(fullPath string) protocol.ErrCode {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	if err := windows.CreateDirectory(pathPtr, nil); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// Rmdir removes an empty directory on NTFS.
func Rmdir(fullPath string) protocol.ErrCode {
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return protocol.ErrInvalidPath
	}
	if err := windows.RemoveDirectory(pathPtr); err != nil {
		return MapWin32Error(err)
	}
	return protocol.ErrOK
}

// SetBasicInfoByHandle atomically updates attributes and up to 4 timestamps via SetFileInformationByHandle(FileBasicInfo).
// Supports NT -1 freeze semantics through preserveMask and automatically opens a temporary FILE_WRITE_ATTRIBUTES handle
// when the supplied handle lacks write-attributes access or is invalid.
func SetBasicInfoByHandle(fullPath string, h windows.Handle, ctimeNs, atimeNs, mtimeNs, chgTimeNs int64, preserveMask uint32, attrs uint32, setAttrs bool) protocol.ErrCode {
	var bi fileBasicInfo
	if (preserveMask & protocol.PreserveCreationTime) != 0 {
		bi.CreationTime = -1
	} else if ctimeNs > 0 {
		bi.CreationTime = unixNsToFiletimeInt64(ctimeNs)
	}
	if (preserveMask & protocol.PreserveAccessTime) != 0 {
		bi.LastAccessTime = -1
	} else if atimeNs > 0 {
		bi.LastAccessTime = unixNsToFiletimeInt64(atimeNs)
	}
	if (preserveMask & protocol.PreserveModifyTime) != 0 {
		bi.LastWriteTime = -1
	} else if mtimeNs > 0 {
		bi.LastWriteTime = unixNsToFiletimeInt64(mtimeNs)
	}
	if (preserveMask & protocol.PreserveChangeTime) != 0 {
		bi.ChangeTime = -1
	} else if chgTimeNs > 0 {
		bi.ChangeTime = unixNsToFiletimeInt64(chgTimeNs)
	}
	if setAttrs {
		cleanAttrs := attrs & fileAttrCreateMask &^ windows.FILE_ATTRIBUTE_DIRECTORY
		if cleanAttrs == 0 {
			cleanAttrs = windows.FILE_ATTRIBUTE_NORMAL
		}
		bi.FileAttributes = cleanAttrs
	}

	if bi.CreationTime == 0 && bi.LastAccessTime == 0 && bi.LastWriteTime == 0 && bi.ChangeTime == 0 && bi.FileAttributes == 0 {
		return protocol.ErrOK
	}

	applyWithHandle := func(target windows.Handle) (bool, error) {
		if setAttrs {
			var std fileStandardInfo
			rStd, _, _ := procGetFileInfoByHandle.Call(
				uintptr(target),
				uintptr(fileStandardInfoClass),
				uintptr(unsafe.Pointer(&std)),
				unsafe.Sizeof(std),
			)
			if rStd != 0 && std.Directory != 0 {
				dirAttrs := (attrs & fileAttrCreateMask) | windows.FILE_ATTRIBUTE_DIRECTORY
				dirAttrs &^= windows.FILE_ATTRIBUTE_NORMAL
				bi.FileAttributes = dirAttrs
			}
		}
		r1, _, e1 := procSetFileInfoByHandle.Call(
			uintptr(target),
			uintptr(fileBasicInfoClass),
			uintptr(unsafe.Pointer(&bi)),
			unsafe.Sizeof(bi),
		)
		return r1 != 0, e1
	}

	if procSetFileInfoByHandle.Find() == nil {
		if h != 0 && h != windows.InvalidHandle {
			ok, err := applyWithHandle(h)
			if ok {
				return protocol.ErrOK
			}
			var errno windows.Errno
			if errors.As(err, &errno) && errno != windows.ERROR_ACCESS_DENIED && errno != windows.ERROR_NOT_SUPPORTED && errno != windows.ERROR_INVALID_FUNCTION {
				return MapWin32Error(err)
			}
		}
		if fullPath != "" {
			pathPtr, err := toExtendedPath(fullPath)
			if err != nil {
				return protocol.ErrInvalidPath
			}
			opened, oErr := windows.CreateFile(
				pathPtr,
				windows.FILE_WRITE_ATTRIBUTES,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_BACKUP_SEMANTICS,
				0,
			)
			if oErr != nil {
				return MapWin32Error(oErr)
			}
			ok, sErr := applyWithHandle(opened)
			_ = windows.CloseHandle(opened)
			if ok {
				return protocol.ErrOK
			}
			var errno windows.Errno
			if !errors.As(sErr, &errno) || (errno != windows.ERROR_NOT_SUPPORTED && errno != windows.ERROR_INVALID_FUNCTION) {
				return MapWin32Error(sErr)
			}
		}
	}

	// Legacy fallback if FileBasicInfo is unsupported.
	return SetTimesAndAttrs(fullPath, h, ctimeNs, atimeNs, mtimeNs, attrs, setAttrs)
}

// SetDeleteDispositionByHandle toggles the delete-on-close disposition on an open handle.
// Prefers FileDispositionInfoEx (POSIX unlink semantics on Win10 1709+) and transparently falls back
// to FileDispositionInfo (class 4) on Windows 7 / Server 2012R2.
func SetDeleteDispositionByHandle(h windows.Handle, deleteFile bool) protocol.ErrCode {
	if h == 0 || h == windows.InvalidHandle {
		return protocol.ErrInvalidArg
	}
	if procSetFileInfoByHandle.Find() != nil {
		return protocol.ErrNotSupported
	}

	var ex fileDispositionInfoEx
	if deleteFile {
		ex.Flags = fileDispositionFlagDelete | fileDispositionFlagPosixSemantic
	}
	r1, _, e1 := procSetFileInfoByHandle.Call(
		uintptr(h),
		uintptr(fileDispositionInfoExClass),
		uintptr(unsafe.Pointer(&ex)),
		unsafe.Sizeof(ex),
	)
	if r1 != 0 {
		return protocol.ErrOK
	}
	var errno windows.Errno
	if errors.As(e1, &errno) &&
		errno != windows.ERROR_NOT_SUPPORTED &&
		errno != windows.ERROR_INVALID_PARAMETER &&
		errno != windows.ERROR_INVALID_FUNCTION {
		return MapWin32Error(e1)
	}

	var legacy fileDispositionInfo
	if deleteFile {
		legacy.DeleteFile = 1
	}
	r2, _, e2 := procSetFileInfoByHandle.Call(
		uintptr(h),
		uintptr(fileDispositionInfoClass),
		uintptr(unsafe.Pointer(&legacy)),
		unsafe.Sizeof(legacy),
	)
	if r2 == 0 {
		return MapWin32Error(e2)
	}
	return protocol.ErrOK
}

// IsDirEmpty checks whether a directory contains any entries other than "." and "..".
func IsDirEmpty(fullPath string) (bool, protocol.ErrCode) {
	entries, _, _, code := ReadDirPaged(fullPath, 0, 1)
	if code != protocol.ErrOK {
		return false, code
	}
	return len(entries) == 0, protocol.ErrOK
}

// SetTimesAndAttrs updates creation/access/modify timestamps and/or Win32 file attributes.
func SetTimesAndAttrs(fullPath string, h windows.Handle, ctimeNs, atimeNs, mtimeNs int64, attrs uint32, setAttrs bool) protocol.ErrCode {
	if ctimeNs > 0 || atimeNs > 0 || mtimeNs > 0 {
		targetHandle := h
		needClose := false
		if targetHandle == 0 || targetHandle == windows.InvalidHandle {
			pathPtr, err := toExtendedPath(fullPath)
			if err != nil {
				return protocol.ErrInvalidPath
			}
			opened, err := windows.CreateFile(
				pathPtr,
				windows.FILE_WRITE_ATTRIBUTES,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_BACKUP_SEMANTICS,
				0,
			)
			if err != nil {
				return MapWin32Error(err)
			}
			targetHandle = opened
			needClose = true
		}
		if needClose {
			defer windows.CloseHandle(targetHandle)
		}

		var cft, aft, mft *windows.Filetime
		if ctimeNs > 0 {
			v := windows.NsecToFiletime(ctimeNs)
			cft = &v
		}
		if atimeNs > 0 {
			v := windows.NsecToFiletime(atimeNs)
			aft = &v
		}
		if mtimeNs > 0 {
			v := windows.NsecToFiletime(mtimeNs)
			mft = &v
		}
		if err := windows.SetFileTime(targetHandle, cft, aft, mft); err != nil {
			return MapWin32Error(err)
		}
	}

	if setAttrs && fullPath != "" {
		pathPtr, err := toExtendedPath(fullPath)
		if err != nil {
			return protocol.ErrInvalidPath
		}
		cleanAttrs := attrs &^ windows.FILE_ATTRIBUTE_DIRECTORY
		if cleanAttrs == 0 {
			cleanAttrs = windows.FILE_ATTRIBUTE_NORMAL
		}
		if err := windows.SetFileAttributes(pathPtr, cleanAttrs); err != nil {
			return MapWin32Error(err)
		}
	}
	return protocol.ErrOK
}

// StatFS queries NTFS partition free space via GetDiskFreeSpaceExW and applies optional directory quota (SPEC 1.6 & 6.2).
func StatFS(hostRoot string, quotaBytes int64) (totalBytes, freeBytes, availBytes uint64, code protocol.ErrCode) {
	absRoot, err := filepath.Abs(filepath.Clean(hostRoot))
	if err != nil {
		return 0, 0, 0, protocol.ErrInvalidPath
	}
	rootPtr, err := toExtendedPath(absRoot)
	if err != nil {
		return 0, 0, 0, protocol.ErrInvalidPath
	}

	if err := windows.GetDiskFreeSpaceEx(rootPtr, &availBytes, &totalBytes, &freeBytes); err != nil {
		return 0, 0, 0, MapWin32Error(err)
	}

	if quotaBytes > 0 {
		used := cachedDirectoryUsage(absRoot)
		qTotal := uint64(quotaBytes)
		var qRem uint64
		if qTotal > used {
			qRem = qTotal - used
		}
		if qTotal < totalBytes {
			totalBytes = qTotal
		}
		if qRem < freeBytes {
			freeBytes = qRem
		}
		if qRem < availBytes {
			availBytes = qRem
		}
	}
	return totalBytes, freeBytes, availBytes, protocol.ErrOK
}

func scanDirectoryUsage(absRoot string) uint64 {
	var total uint64
	_ = filepath.WalkDir(absRoot, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Size() > 0 {
			total += uint64(info.Size())
		}
		return nil
	})
	return total
}

// cachedDirectoryUsage uses stale-while-revalidate + singleflight deduplication (60s TTL)
// so concurrent StatFS / dashboard calls never trigger a WalkDir thundering herd.
func cachedDirectoryUsage(absRoot string) uint64 {
	const usageTTL = 60 * time.Second

	usageCacheMu.Lock()
	entry, ok := usageCache[absRoot]
	if ok && !entry.updatedAt.IsZero() {
		if time.Since(entry.updatedAt) < usageTTL {
			val := entry.usedBytes
			usageCacheMu.Unlock()
			return val
		}
		// Stale value available: return immediately and refresh asynchronously in a single goroutine.
		val := entry.usedBytes
		if !entry.inFlight {
			entry.inFlight = true
			go func(root string, e *cachedDirUsage) {
				total := scanDirectoryUsage(root)
				usageCacheMu.Lock()
				e.usedBytes = total
				e.updatedAt = time.Now()
				e.inFlight = false
				usageCacheMu.Unlock()
			}(absRoot, entry)
		}
		usageCacheMu.Unlock()
		return val
	}

	// Cold cache: deduplicate concurrent first-time scans via doneCh.
	if ok && entry.inFlight && entry.doneCh != nil {
		waitCh := entry.doneCh
		usageCacheMu.Unlock()
		<-waitCh
		usageCacheMu.Lock()
		val := entry.usedBytes
		usageCacheMu.Unlock()
		return val
	}

	doneCh := make(chan struct{})
	entry = &cachedDirUsage{inFlight: true, doneCh: doneCh}
	usageCache[absRoot] = entry
	usageCacheMu.Unlock()

	total := scanDirectoryUsage(absRoot)

	usageCacheMu.Lock()
	entry.usedBytes = total
	entry.updatedAt = time.Now()
	entry.inFlight = false
	entry.doneCh = nil
	close(doneCh)
	usageCacheMu.Unlock()
	return total
}

// MapWin32Error maps native Windows kernel errors to canonical LanDrive protocol error codes.
func MapWin32Error(err error) protocol.ErrCode {
	if err == nil {
		return protocol.ErrOK
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
			return protocol.ErrNotFound
		case windows.ERROR_ACCESS_DENIED, windows.ERROR_PRIVILEGE_NOT_HELD:
			return protocol.ErrPermissionDenied
		case windows.ERROR_WRITE_PROTECT:
			return protocol.ErrReadOnlyShare
		case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION:
			return protocol.ErrSharingViolation
		case windows.ERROR_FILE_EXISTS, windows.ERROR_ALREADY_EXISTS:
			return protocol.ErrAlreadyExists
		case windows.ERROR_DIR_NOT_EMPTY:
			return protocol.ErrDirNotEmpty
		case windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL:
			return protocol.ErrDiskFull
		case windows.ERROR_INVALID_HANDLE:
			return protocol.ErrInvalidHandle
		case windows.ERROR_DIRECTORY:
			return protocol.ErrNotDir
		case windows.ERROR_INVALID_NAME, windows.ERROR_FILENAME_EXCED_RANGE, windows.ERROR_BAD_PATHNAME:
			return protocol.ErrInvalidPath
		case windows.ERROR_INVALID_PARAMETER:
			return protocol.ErrInvalidArg
		case windows.ERROR_NOT_SUPPORTED:
			return protocol.ErrNotSupported
		}
	}
	return protocol.ErrIO
}
