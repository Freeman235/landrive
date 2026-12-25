//go:build windows

package winfspnative

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	callbackOnce sync.Once
	globalIface  FileSystemInterface

	registryMu sync.RWMutex
	nextHostID atomic.Uint64
	hosts      = make(map[uint64]*Host)
)

// Host manages the lifetime of one mounted native WinFsp filesystem instance.
// Zero Go pointers are ever passed to C: UserContext holds a uint64 hostID, and
// each FileContext holds a uint64 fileCtxID resolved through h.ctxMap.
type Host struct {
	id   uint64
	fs   NativeFS
	opts HostOptions

	fsPtr       uintptr
	unmountOnce sync.Once
	doneCh      chan struct{}
	doneOnce    sync.Once

	ctxMu     sync.RWMutex
	nextCtxID atomic.Uint64
	ctxMap    map[uint64]interface{}
}

func NewHost(fs NativeFS, opts HostOptions) (*Host, error) {
	if fs == nil {
		return nil, fmt.Errorf("winfspnative: nil NativeFS")
	}
	if opts.FileSystemName == "" {
		opts.FileSystemName = "NTFS"
	}
	if opts.ThreadCount == 0 {
		opts.ThreadCount = 16
	}
	if opts.VolumeInfoTimeoutMs == 0 {
		opts.VolumeInfoTimeoutMs = 2000
	}
	if opts.DirInfoTimeoutMs == 0 {
		opts.DirInfoTimeoutMs = opts.FileInfoTimeoutMs
	}
	if opts.SecurityTimeoutMs == 0 {
		opts.SecurityTimeoutMs = opts.FileInfoTimeoutMs
	}
	id := nextHostID.Add(1)
	return &Host{
		id:     id,
		fs:     fs,
		opts:   opts,
		doneCh: make(chan struct{}),
		ctxMap: make(map[uint64]interface{}),
	}, nil
}

func (h *Host) Done() <-chan struct{} {
	return h.doneCh
}

func (h *Host) signalDone() {
	h.doneOnce.Do(func() {
		close(h.doneCh)
	})
}

func (h *Host) storeCtx(ctx interface{}) uint64 {
	id := h.nextCtxID.Add(1)
	h.ctxMu.Lock()
	h.ctxMap[id] = ctx
	h.ctxMu.Unlock()
	return id
}

func (h *Host) loadCtx(id uint64) (interface{}, bool) {
	if id == 0 {
		return nil, false
	}
	h.ctxMu.RLock()
	v, ok := h.ctxMap[id]
	h.ctxMu.RUnlock()
	return v, ok
}

func (h *Host) deleteCtx(id uint64) interface{} {
	if id == 0 {
		return nil
	}
	h.ctxMu.Lock()
	v := h.ctxMap[id]
	delete(h.ctxMap, id)
	h.ctxMu.Unlock()
	return v
}

func lookupHost(fsPtr uintptr) *Host {
	if fsPtr == 0 {
		return nil
	}
	hdr := (*fileSystemHeader)(unsafe.Pointer(fsPtr))
	id := uint64(hdr.UserContext)
	if id == 0 {
		return nil
	}
	registryMu.RLock()
	h := hosts[id]
	registryMu.RUnlock()
	return h
}

func pwstrToString(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(ptr)))
}

// initGlobalCallbacks allocates the process-wide static callback table EXACTLY ONCE
// to stay permanently under Go's 2000 syscall.NewCallback slot limit.
func initGlobalCallbacks() {
	callbackOnce.Do(func() {
		globalIface = FileSystemInterface{
			GetVolumeInfo:     syscall.NewCallback(cbGetVolumeInfo),
			GetSecurityByName: syscall.NewCallback(cbGetSecurityByName),
			Create:            syscall.NewCallback(cbCreate),
			Open:              syscall.NewCallback(cbOpen),
			Overwrite:         syscall.NewCallback(cbOverwrite),
			Cleanup:           syscall.NewCallback(cbCleanup),
			Close:             syscall.NewCallback(cbClose),
			Read:              syscall.NewCallback(cbRead),
			Write:             syscall.NewCallback(cbWrite),
			Flush:             syscall.NewCallback(cbFlush),
			GetFileInfo:       syscall.NewCallback(cbGetFileInfo),
			SetBasicInfo:      syscall.NewCallback(cbSetBasicInfo),
			SetFileSize:       syscall.NewCallback(cbSetFileSize),
			CanDelete:         syscall.NewCallback(cbCanDelete),
			Rename:            syscall.NewCallback(cbRename),
			GetSecurity:       syscall.NewCallback(cbGetSecurity),
			ReadDirectory:     syscall.NewCallback(cbReadDirectory),
			GetDirInfoByName:  syscall.NewCallback(cbGetDirInfoByName),
			SetDelete:         syscall.NewCallback(cbSetDelete),
			DispatcherStopped: syscall.NewCallback(cbDispatcherStopped),
		}
	})
}

func (h *Host) buildVolumeParams() VolumeParams {
	var vp VolumeParams
	vp.Version = uint16(unsafe.Sizeof(vp))
	vp.SectorSize = 4096
	vp.SectorsPerAllocationUnit = 1
	vp.MaxComponentLength = 255
	vp.VolumeCreationTime = UnixNsToFileTime(time.Now().UnixNano())
	vp.VolumeSerialNumber = 0x4C440220
	vp.FileInfoTimeout = h.opts.FileInfoTimeoutMs
	vp.SetVolumeInfoTimeout(h.opts.VolumeInfoTimeoutMs)
	vp.SetDirInfoTimeout(h.opts.DirInfoTimeoutMs)
	vp.SetSecurityTimeout(h.opts.SecurityTimeoutMs)

	vp.SetCaseSensitiveSearch(h.opts.CaseSensitive)
	vp.SetCasePreservedNames(true)
	vp.SetUnicodeOnDisk(true)
	vp.SetPersistentAcls(false)
	vp.SetReadOnlyVolume(h.opts.ReadOnly)
	vp.SetPassQueryDirectoryPattern(false)
	vp.SetPassQueryDirectoryFileName(true)
	vp.SetPostCleanupWhenModifiedOnly(true)
	vp.SetFlushAndPurgeOnCleanup(true)
	// Per-handle FileContext semantics (matches WinFsp passthrough.c): without this, WinFsp shares
	// a single FileNode context across concurrent opens, so closing one handle deletes the ctxMap
	// entry for all other still-open handles and causes permanent ERROR_INVALID_HANDLE (code 6).
	vp.SetUmFileContextIsUserContext2(true)
	vp.SetSupportsPosixUnlinkRename(h.opts.SupportsPosixDelete)
	vp.SetFileSystemName(h.opts.FileSystemName)
	if strings.TrimSpace(h.opts.VolumePrefix) != "" {
		vp.SetPrefix(strings.TrimSpace(h.opts.VolumePrefix))
	}
	return vp
}

// Mount creates the WinFsp kernel device, attaches mountPoint (e.g. "Z:" or "\\.\Z:"), and starts the dispatcher.
func (h *Host) Mount(mountPoint string) error {
	if err := EnsureLoaded(); err != nil {
		return err
	}
	if err := ensureSecurityDescriptors(); err != nil {
		return err
	}
	initGlobalCallbacks()

	deviceName := DiskDeviceName
	if strings.TrimSpace(h.opts.VolumePrefix) != "" {
		deviceName = NetDeviceName
	}
	devPtr, err := windows.UTF16PtrFromString(deviceName)
	if err != nil {
		return err
	}

	vp := h.buildVolumeParams()
	var fsPtr uintptr

	registryMu.Lock()
	hosts[h.id] = h
	registryMu.Unlock()

	st, _, _ := procFspFSCreate.Call(
		uintptr(unsafe.Pointer(devPtr)),
		uintptr(unsafe.Pointer(&vp)),
		uintptr(unsafe.Pointer(&globalIface)),
		uintptr(unsafe.Pointer(&fsPtr)),
	)
	if NTSTATUS(st) != StatusSuccess || fsPtr == 0 {
		registryMu.Lock()
		delete(hosts, h.id)
		registryMu.Unlock()
		return fmt.Errorf("winfspnative: FspFileSystemCreate failed: NTSTATUS 0x%08X", uint32(st))
	}

	h.fsPtr = fsPtr
	hdr := (*fileSystemHeader)(unsafe.Pointer(fsPtr))
	hdr.UserContext = uintptr(h.id)

	if procFspFSSetOpGuardStrategy.Find() == nil {
		procFspFSSetOpGuardStrategy.Call(fsPtr, uintptr(OpGuardStrategyFine))
	}

	var mpPtr uintptr
	if mp := strings.TrimSpace(mountPoint); mp != "" {
		p, pErr := windows.UTF16PtrFromString(mp)
		if pErr != nil {
			h.cleanupFS()
			return pErr
		}
		mpPtr = uintptr(unsafe.Pointer(p))
	}
	st, _, _ = procFspFSSetMountPoint.Call(fsPtr, mpPtr)
	if NTSTATUS(st) != StatusSuccess {
		h.cleanupFS()
		return fmt.Errorf("winfspnative: FspFileSystemSetMountPoint(%q) failed: NTSTATUS 0x%08X", mountPoint, uint32(st))
	}

	st, _, _ = procFspFSStartDispatcher.Call(fsPtr, uintptr(h.opts.ThreadCount))
	if NTSTATUS(st) != StatusSuccess {
		procFspFSRemoveMountPoint.Call(fsPtr)
		h.cleanupFS()
		return fmt.Errorf("winfspnative: FspFileSystemStartDispatcher failed: NTSTATUS 0x%08X", uint32(st))
	}
	return nil
}

func (h *Host) cleanupFS() {
	if h.fsPtr != 0 {
		procFspFSDelete.Call(h.fsPtr)
		h.fsPtr = 0
	}
	registryMu.Lock()
	delete(hosts, h.id)
	registryMu.Unlock()
	h.ctxMu.Lock()
	h.ctxMap = make(map[uint64]interface{})
	h.ctxMu.Unlock()
	h.signalDone()
}

// Unmount gracefully stops the WinFsp dispatcher, removes the mount point, and releases native resources.
func (h *Host) Unmount() error {
	h.unmountOnce.Do(func() {
		if h.fsPtr != 0 {
			procFspFSStopDispatcher.Call(h.fsPtr)
			procFspFSRemoveMountPoint.Call(h.fsPtr)
			h.cleanupFS()
		} else {
			h.signalDone()
		}
	})
	return nil
}

func cbGetVolumeInfo(fsPtr, volInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in GetVolumeInfo: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || volInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	vi := (*VolumeInfo)(unsafe.Pointer(volInfoPtr))
	return uintptr(h.fs.GetVolumeInfo(vi))
}

func cbGetSecurityByName(fsPtr, fileNamePtr, pFileAttrs, sdBuf, pSDSize uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in GetSecurityByName: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	var attrsPtr *uint32
	if pFileAttrs != 0 {
		attrsPtr = (*uint32)(unsafe.Pointer(pFileAttrs))
	}
	return uintptr(h.fs.GetSecurityByName(pwstrToString(fileNamePtr), attrsPtr, sdBuf, pSDSize))
}

func cbCreate(fsPtr, fileNamePtr, createOptions, grantedAccess, fileAttrs, secDesc, allocSize, pFileCtx, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Create: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || pFileCtx == 0 || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	openInfo := (*OpenFileInfo)(unsafe.Pointer(fileInfoPtr))
	ctx, st := h.fs.Create(pwstrToString(fileNamePtr), uint32(createOptions), uint32(grantedAccess), uint32(fileAttrs), uint64(allocSize), openInfo)
	if st != StatusSuccess {
		return uintptr(st)
	}
	*(*uintptr)(unsafe.Pointer(pFileCtx)) = uintptr(h.storeCtx(ctx))
	return uintptr(StatusSuccess)
}

func cbOpen(fsPtr, fileNamePtr, createOptions, grantedAccess, pFileCtx, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Open: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || pFileCtx == 0 || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	openInfo := (*OpenFileInfo)(unsafe.Pointer(fileInfoPtr))
	ctx, st := h.fs.Open(pwstrToString(fileNamePtr), uint32(createOptions), uint32(grantedAccess), openInfo)
	if st != StatusSuccess {
		return uintptr(st)
	}
	*(*uintptr)(unsafe.Pointer(pFileCtx)) = uintptr(h.storeCtx(ctx))
	return uintptr(StatusSuccess)
}

func cbOverwrite(fsPtr, fileCtxID, fileAttrs, replaceAttrs, allocSize, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Overwrite: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	fi := (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	return uintptr(h.fs.Overwrite(ctx, uint32(fileAttrs), byte(replaceAttrs) != 0, uint64(allocSize), fi))
}

func cbCleanup(fsPtr, fileCtxID, fileNamePtr, flags uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Cleanup: %v", r)
		}
		ret = 0
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return 0
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return 0
	}
	h.fs.Cleanup(ctx, pwstrToString(fileNamePtr), uint32(flags))
	return 0
}

func cbClose(fsPtr, fileCtxID uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Close: %v", r)
		}
		ret = 0
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return 0
	}
	if ctx := h.deleteCtx(uint64(fileCtxID)); ctx != nil {
		h.fs.Close(ctx)
	}
	return 0
}

func cbRead(fsPtr, fileCtxID, bufPtr, offset, length, pBytesTransferred uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Read: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || pBytesTransferred == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	n := uint32(length)
	var slice []byte
	if bufPtr != 0 && n > 0 {
		slice = unsafe.Slice((*byte)(unsafe.Pointer(bufPtr)), int(n))
	}
	readBytes, st := h.fs.Read(ctx, slice, uint64(offset))
	*(*uint32)(unsafe.Pointer(pBytesTransferred)) = readBytes
	return uintptr(st)
}

func cbWrite(fsPtr, fileCtxID, bufPtr, offset, length, writeToEOF, constrainedIO, pBytesTransferred, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Write: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || pBytesTransferred == 0 || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	n := uint32(length)
	var slice []byte
	if bufPtr != 0 && n > 0 {
		slice = unsafe.Slice((*byte)(unsafe.Pointer(bufPtr)), int(n))
	}
	fi := (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	written, st := h.fs.Write(ctx, slice, uint64(offset), byte(writeToEOF) != 0, byte(constrainedIO) != 0, fi)
	*(*uint32)(unsafe.Pointer(pBytesTransferred)) = written
	return uintptr(st)
}

func cbFlush(fsPtr, fileCtxID, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Flush: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	var ctx interface{}
	if fileCtxID != 0 {
		var ok bool
		ctx, ok = h.loadCtx(uint64(fileCtxID))
		if !ok {
			return uintptr(StatusInvalidHandle)
		}
	}
	var fi *FileInfo
	if fileInfoPtr != 0 {
		fi = (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	}
	return uintptr(h.fs.Flush(ctx, fi))
}

func cbGetFileInfo(fsPtr, fileCtxID, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in GetFileInfo: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	fi := (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	return uintptr(h.fs.GetFileInfo(ctx, fi))
}

func cbSetBasicInfo(fsPtr, fileCtxID, fileAttrs, ctime, atime, mtime, chgTime, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in SetBasicInfo: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	fi := (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	return uintptr(h.fs.SetBasicInfo(ctx, uint32(fileAttrs), uint64(ctime), uint64(atime), uint64(mtime), uint64(chgTime), fi))
}

func cbSetFileSize(fsPtr, fileCtxID, newSize, setAllocSize, fileInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in SetFileSize: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || fileInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	fi := (*FileInfo)(unsafe.Pointer(fileInfoPtr))
	return uintptr(h.fs.SetFileSize(ctx, uint64(newSize), byte(setAllocSize) != 0, fi))
}

func cbCanDelete(fsPtr, fileCtxID, fileNamePtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in CanDelete: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	return uintptr(h.fs.CanDelete(ctx, pwstrToString(fileNamePtr)))
}

func cbSetDelete(fsPtr, fileCtxID, fileNamePtr, deleteFile uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in SetDelete: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	return uintptr(h.fs.SetDelete(ctx, pwstrToString(fileNamePtr), byte(deleteFile) != 0))
}

func cbRename(fsPtr, fileCtxID, fileNamePtr, newFileNamePtr, replaceIfExists uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in Rename: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	return uintptr(h.fs.Rename(ctx, pwstrToString(fileNamePtr), pwstrToString(newFileNamePtr), byte(replaceIfExists) != 0))
}

func cbGetSecurity(fsPtr, fileCtxID, sdBuf, pSDSize uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in GetSecurity: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	return uintptr(h.fs.GetSecurity(ctx, sdBuf, pSDSize))
}

func cbReadDirectory(fsPtr, fileCtxID, patternPtr, markerPtr, bufPtr, length, pBytesTransferred uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in ReadDirectory: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || bufPtr == 0 || pBytesTransferred == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	*(*uint32)(unsafe.Pointer(pBytesTransferred)) = 0
	bufFull := false
	addFn := func(name string, fi FileInfo) bool {
		di := BuildDirInfo(name, fi)
		if !AddDirInfo(di, bufPtr, uint32(length), pBytesTransferred) {
			bufFull = true
			return false
		}
		return true
	}
	st := h.fs.ReadDirectory(ctx, pwstrToString(patternPtr), pwstrToString(markerPtr), addFn)
	if st == StatusSuccess && !bufFull {
		AddDirInfoEOF(bufPtr, uint32(length), pBytesTransferred)
	}
	return uintptr(st)
}

func cbGetDirInfoByName(fsPtr, fileCtxID, fileNamePtr, dirInfoPtr uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in GetDirInfoByName: %v", r)
			ret = uintptr(StatusInternalError)
		}
	}()
	h := lookupHost(fsPtr)
	if h == nil || dirInfoPtr == 0 {
		return uintptr(StatusInvalidParameter)
	}
	ctx, ok := h.loadCtx(uint64(fileCtxID))
	if !ok {
		return uintptr(StatusInvalidHandle)
	}
	entry, st := h.fs.GetDirInfoByName(ctx, pwstrToString(fileNamePtr))
	if st != StatusSuccess {
		return uintptr(st)
	}
	diBytes := BuildDirInfo(entry.Name, entry.Info)
	if len(diBytes) > DirInfoHeaderSize+255*2 {
		return uintptr(StatusObjectNameInvalid)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(dirInfoPtr)), len(diBytes))
	copy(dst, diBytes)
	return uintptr(StatusSuccess)
}

func cbDispatcherStopped(fsPtr, normally uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ERROR] winfspnative panic in DispatcherStopped: %v", r)
		}
		ret = 0
	}()
	h := lookupHost(fsPtr)
	if h == nil {
		return 0
	}
	h.signalDone()
	if h.opts.OnStopped != nil {
		h.opts.OnStopped(byte(normally) != 0)
	}
	return 0
}
