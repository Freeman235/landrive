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
	procSetFilePointerEx    = modkernel32.NewProc("SetFilePointerEx")
	procSetFileInfoByHandle = modkernel32.NewProc("SetFileInformationByHandle")
	procFindFirstFileExW    = modkernel32.NewProc("FindFirstFileExW")

	usageCacheMu sync.Mutex
	usageCache   = make(map[string]*cachedDirUsage)

	realRootMu    sync.RWMutex
	realRootCache = make(map[string]cachedRealRoot)
)

const (
	fileEndOfFileInfoClass = 6 // FILE_INFO_BY_HANDLE_CLASS::FileEndOfFileInfo
	findExInfoBasic        = 1 // FINDEX_INFO_LEVELS::FindExInfoBasic
	findExSearchNameMatch  = 0 // FINDEX_SEARCH_OPS::FindExSearchNameMatch
	findFirstExLargeFetch  = 2 // FIND_FIRST_EX_LARGE_FETCH
)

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

// VerifyHandleWithinRoot queries the kernel for the canonical final path of an already-opened handle
// (via GetFinalPathNameByHandleW) and confirms it resides inside shareRoot, closing symlink/junction TOCTOU races.
func VerifyHandleWithinRoot(h windows.Handle, shareRoot string) protocol.ErrCode {
	if h == 0 || h == windows.InvalidHandle {
		return protocol.ErrInvalidArg
	}
	if strings.TrimSpace(shareRoot) == "" {
		return protocol.ErrInvalidPath
	}
	absRoot, err := filepath.Abs(filepath.Clean(shareRoot))
	if err != nil {
		return protocol.ErrInvalidPath
	}
	realRoot := getCachedRealRoot(absRoot)

	buf := make([]uint16, 512)
	const fileNameNormalized = 0x0
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized)
		if err != nil {
			return protocol.ErrPermissionDenied
		}
		if n == 0 {
			return protocol.ErrPermissionDenied
		}
		if n < uint32(len(buf)) {
			finalPath := filepath.Clean(normalizeExtendedWinPath(windows.UTF16ToString(buf[:n])))
			if !isWithinRoot(realRoot, finalPath) {
				return protocol.ErrPermissionDenied
			}
			return protocol.ErrOK
		}
		if n > 32768 {
			return protocol.ErrPermissionDenied
		}
		buf = make([]uint16, n+1)
	}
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
	pathPtr, err := toExtendedPath(fullPath)
	if err != nil {
		return windows.InvalidHandle, protocol.AttrEntry{}, protocol.ErrInvalidPath
	}
	if attrs == 0 {
		attrs = windows.FILE_ATTRIBUTE_NORMAL
	}

	h, err := windows.CreateFile(
		pathPtr,
		desiredAccess,
		shareMode,
		nil,
		creationDisposition,
		attrs,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, protocol.AttrEntry{}, MapWin32Error(err)
	}

	attr, code := GetAttrByHandle(h, filepath.Base(fullPath))
	if code != protocol.ErrOK {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, protocol.AttrEntry{}, code
	}
	return h, attr, protocol.ErrOK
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

// GetAttrByHandle queries NTFS metadata from an open Windows handle.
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
	return protocol.AttrEntry{
		Name:           name,
		Size:           size,
		Attributes:     info.FileAttributes,
		IsDir:          isDir,
		CreationTimeNs: info.CreationTime.Nanoseconds(),
		AccessTimeNs:   info.LastAccessTime.Nanoseconds(),
		ModifyTimeNs:   info.LastWriteTime.Nanoseconds(),
	}, protocol.ErrOK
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
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 2000 {
		limit = 1000
	}

	pattern := strings.TrimRight(fullPath, `\`) + `\*`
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
