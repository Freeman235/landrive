//go:build windows

package vfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/winfsp/cgofuse/fuse"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/winfspnative"
)

const (
	// NT data access bits (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA).
	// When none of these are requested in Open(grantedAccess), the go-smb2 fallback
	// skips opening a remote *smb2.File handle eagerly and serves metadata from MetaCache.
	ntDataAccessMask uint32 = 0x00000007
)

var (
	_ winfspnative.NativeFS = (*SMBNativeFS)(nil)
	_ MountBackend          = (*SMBNativeFS)(nil)
)

// SMBNativeFS implements winfspnative.NativeFS for SMB drives.
// By default it runs over *SMBUnionFS (go-smb2) with lazy handle opening, local MetaCache/DiskCache,
// async staging uploads, and full 9/9 semantics. When useNativeUNC is explicitly enabled (opt-in
// per drive or LANDRIVE_SMB_FORCE_UNC=1) on standard port 445, it attempts Windows kernel UNC
// passthrough and transparently falls back to go-smb2 on credential conflict (1219) or non-445 ports.
type SMBNativeFS struct {
	volName string
	unc     *smbUncBackend // non-nil when using Windows native UNC passthrough
	legacy  *SMBUnionFS    // non-nil when using go-smb2
}

type smbNativeHandle struct {
	fh            uint64
	h             *smbHandle
	relPath       string
	isDir         bool
	isVRoot       bool
	isEntryRoot   bool
	lazy          bool
	grantedAccess uint32
	deleteOnClose atomic.Bool
}

func NewSMBNativeFS(cfg *config.DriveConfig, fileInfoTimeoutMs, readAheadKB, cacheSizeMB int, disk *DiskCache, uploader *upload.Manager, asyncUpload bool, useNativeUNC bool) (*SMBNativeFS, error) {
	if useNativeUNC {
		unc, err := newSMBUncBackend(cfg)
		if err == nil {
			return &SMBNativeFS{unc: unc}, nil
		}
		if !errors.Is(err, errSMBUncFallback) {
			return nil, err
		}
	}
	leg, lErr := NewSMBUnionFS(cfg, fileInfoTimeoutMs, readAheadKB, cacheSizeMB, disk, uploader, asyncUpload)
	if lErr != nil {
		return nil, lErr
	}
	return &SMBNativeFS{legacy: leg}, nil
}

// UsesNativeUNC reports whether this SMBNativeFS is backed by Windows kernel UNC passthrough.
func (fs *SMBNativeFS) UsesNativeUNC() bool {
	return fs != nil && fs.unc != nil
}

func (fs *SMBNativeFS) SetVolumeName(name string) {
	trimmed := strings.TrimSpace(name)
	fs.volName = trimmed
	if fs.unc != nil {
		fs.unc.volName = trimmed
	}
}

func (fs *SMBNativeFS) GetSpaceInfo() SpaceInfo {
	if fs.unc != nil {
		return fs.unc.GetSpaceInfo()
	}
	if fs.legacy != nil {
		return fs.legacy.GetSpaceInfo()
	}
	return SpaceInfo{Unlimited: true}
}

func (fs *SMBNativeFS) GetCacheStats() CacheStats {
	if fs.legacy != nil {
		return fs.legacy.GetCacheStats()
	}
	return CacheStats{}
}

func (fs *SMBNativeFS) ClearCache() {
	if fs.legacy != nil {
		fs.legacy.ClearCache()
	}
}

func (fs *SMBNativeFS) HealthCheck() error {
	if fs.unc != nil {
		return fs.unc.HealthCheck()
	}
	if fs.legacy != nil {
		return fs.legacy.HealthCheck()
	}
	return fmt.Errorf("SMB 后端未初始化")
}

func (fs *SMBNativeFS) CloseBackend() {
	if fs.unc != nil {
		fs.unc.CloseBackend()
		return
	}
	if fs.legacy != nil {
		fs.legacy.CloseBackend()
	}
}

func mapOSFileErrToNTSTATUS(err error) winfspnative.NTSTATUS {
	if err == nil {
		return winfspnative.StatusSuccess
	}
	if os.IsNotExist(err) {
		return winfspnative.StatusObjectNameNotFound
	}
	if os.IsExist(err) {
		return winfspnative.StatusObjectNameCollision
	}
	if os.IsPermission(err) {
		return winfspnative.StatusAccessDenied
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"), strings.Contains(msg, "no such file"), strings.Contains(msg, "does not exist"), strings.Contains(msg, "object name not found"):
		return winfspnative.StatusObjectNameNotFound
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "file exists"), strings.Contains(msg, "object name collision"):
		return winfspnative.StatusObjectNameCollision
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "access is denied"), strings.Contains(msg, "status_access_denied"):
		return winfspnative.StatusAccessDenied
	case strings.Contains(msg, "sharing violation"), strings.Contains(msg, "busy"), strings.Contains(msg, "in use"):
		return winfspnative.StatusSharingViolation
	case strings.Contains(msg, "not empty"), strings.Contains(msg, "directory not empty"):
		return winfspnative.StatusDirectoryNotEmpty
	case strings.Contains(msg, "is a directory"):
		return winfspnative.StatusFileIsADirectory
	case strings.Contains(msg, "not a directory"):
		return winfspnative.StatusNotADirectory
	case strings.Contains(msg, "no space"), strings.Contains(msg, "disk full"):
		return winfspnative.StatusDiskFull
	case strings.Contains(msg, "read-only"), strings.Contains(msg, "write protect"):
		return winfspnative.StatusMediaWriteProtected
	default:
		return winfspnative.StatusInternalError
	}
}

func (fs *SMBNativeFS) resolveNormalizedLegacyNT(rel string) string {
	cleaned := ntToRel(rel)
	if cleaned == "/" {
		return `\`
	}
	_, out := fs.legacy.Getpath(cleaned, ^uint64(0))
	return relToNT(out)
}

func (fs *SMBNativeFS) statLegacyCached(rel string, bypass bool) (CachedAttr, winfspnative.NTSTATUS) {
	leg := fs.legacy
	if sz, mt, active := leg.lookupActiveStage(rel); active {
		return CachedAttr{Name: path.Base(rel), IsDir: false, Size: sz, ModifyTimeNs: mt.UnixNano()}, winfspnative.StatusSuccess
	}
	if pend, ok := leg.uploader.LookupPending(leg.driveID, rel); ok {
		return CachedAttr{Name: pend.Name, IsDir: false, Size: pend.Size, ModifyTimeNs: pend.ModTime.UnixNano()}, winfspnative.StatusSuccess
	}
	ms, sub, isVRoot, isEntryRoot, ok := leg.resolve(rel)
	if !ok {
		return CachedAttr{}, winfspnative.StatusObjectNameNotFound
	}
	if isVRoot || isEntryRoot {
		name := "/"
		if isEntryRoot && ms != nil {
			name = ms.alias
		}
		return CachedAttr{Name: name, IsDir: true, Attributes: winAttrDirectory, ModifyTimeNs: time.Now().UnixNano()}, winfspnative.StatusSuccess
	}
	if !bypass {
		if ca, exists, hit := leg.meta.GetAttr(rel); hit {
			if !exists {
				return CachedAttr{}, winfspnative.StatusObjectNameNotFound
			}
			return ca, winfspnative.StatusSuccess
		}
	}
	gen := leg.currentConnGen()
	fi, err := ms.share.Stat(sub)
	if err != nil && isSMBConnErr(err) {
		if leg.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := leg.resolve(rel); ok2 && ms2 != nil {
				fi, err = ms2.share.Stat(sub2)
			}
		}
	}
	if err != nil {
		st := mapOSFileErrToNTSTATUS(err)
		if st == winfspnative.StatusObjectNameNotFound {
			leg.meta.PutNotFound(rel)
		}
		return CachedAttr{}, st
	}
	ca := CachedAttr{
		Name:         fi.Name(),
		IsDir:        fi.IsDir(),
		Size:         fi.Size(),
		ModifyTimeNs: fi.ModTime().UnixNano(),
	}
	leg.meta.PutAttr(rel, ca)
	if !ca.IsDir {
		leg.chunks.ValidateFile(rel, FileVersion{MtimeNs: ca.ModifyTimeNs, Size: ca.Size, Valid: true})
	}
	return ca, winfspnative.StatusSuccess
}

func cachedAttrToWinFI(ca *CachedAttr, forceRO bool) winfspnative.FileInfo {
	return synthWinFileInfo(ca.IsDir, ca.Size, time.Unix(0, ca.ModifyTimeNs), forceRO)
}

func (fs *SMBNativeFS) GetVolumeInfo(vi *winfspnative.VolumeInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.GetVolumeInfo(vi)
	}
	si := fs.legacy.GetSpaceInfo()
	if si.Unlimited {
		vi.TotalSize = 1024 * 1024 * 1024 * 1024
		vi.FreeSize = 512 * 1024 * 1024 * 1024
	} else {
		vi.TotalSize = si.TotalBytes
		vi.FreeSize = si.FreeBytes
	}
	label := fs.volName
	if label == "" {
		label = "SMB"
	}
	vi.SetVolumeLabel(label)
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) GetSecurityByName(fileName string, pFileAttrs *uint32, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.GetSecurityByName(fileName, pFileAttrs, sdBuf, pSDSize)
	}
	rel := ntToRel(fileName)
	ca, st := fs.statLegacyCached(rel, false)
	if st != winfspnative.StatusSuccess {
		return st
	}
	if pFileAttrs != nil {
		*pFileAttrs = cachedAttrToWinFI(&ca, fs.legacy.readOnly).FileAttributes
	}
	sd, err := winfspnative.GetCachedSecurityDescriptor(fs.legacy.readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (fs *SMBNativeFS) GetSecurity(ctx interface{}, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.GetSecurity(ctx, sdBuf, pSDSize)
	}
	sd, err := winfspnative.GetCachedSecurityDescriptor(fs.legacy.readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (fs *SMBNativeFS) Create(fileName string, createOptions, grantedAccess, fileAttrs uint32, allocationSize uint64, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	if fs.unc != nil {
		return fs.unc.Create(fileName, createOptions, grantedAccess, fileAttrs, allocationSize, openInfo)
	}
	leg := fs.legacy
	if leg.readOnly {
		return nil, winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	ms, sub, isVRoot, isEntryRoot, ok := leg.resolve(rel)
	if !ok {
		return nil, winfspnative.StatusObjectPathNotFound
	}
	if isVRoot || isEntryRoot {
		return nil, winfspnative.StatusObjectNameCollision
	}
	isDir := (createOptions & winfspnative.FileDirectoryFile) != 0
	if isDir {
		gen := leg.currentConnGen()
		err := ms.share.Mkdir(sub, 0755)
		if err != nil && isSMBConnErr(err) && leg.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := leg.resolve(rel); ok2 && ms2 != nil {
				err = ms2.share.Mkdir(sub2, 0755)
			}
		}
		if err != nil {
			return nil, mapOSFileErrToNTSTATUS(err)
		}
		leg.meta.Invalidate(rel)
		openInfo.FileInfo = synthWinFileInfo(true, 0, time.Now(), false)
		openInfo.SetNormalizedName(fs.resolveNormalizedLegacyNT(rel))
		nh := &smbNativeHandle{relPath: rel, isDir: true, lazy: true, grantedAccess: grantedAccess}
		nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
		return nh, winfspnative.StatusSuccess
	}

	// Strict O_CREATE|O_EXCL|O_RDWR prevents truncating existing files (same or different case).
	osFlags := os.O_CREATE | os.O_EXCL | os.O_RDWR
	gen := leg.currentConnGen()
	f, err := ms.share.OpenFile(sub, osFlags, 0666)
	if err != nil && isSMBConnErr(err) && leg.reconnect(gen, err) == nil {
		if ms2, sub2, _, _, ok2 := leg.resolve(rel); ok2 && ms2 != nil {
			ms, sub = ms2, sub2
			f, err = ms.share.OpenFile(sub, osFlags, 0666)
		}
	}
	if err != nil {
		return nil, mapOSFileErrToNTSTATUS(err)
	}
	leg.invalidatePathCache(rel)
	openInfo.FileInfo = synthWinFileInfo(false, 0, time.Now(), false)
	openInfo.SetNormalizedName(fs.resolveNormalizedLegacyNT(rel))

	canStage := leg.asyncUpload && leg.uploader != nil &&
		(createOptions&winfspnative.FileDeleteOnClose) == 0 &&
		!IsSyncOnlyFileName(rel) &&
		!leg.uploader.IsPanelUploading(leg.driveLetter, rel)
	var sh *smbHandle
	if canStage {
		if sf, sp, sErr := CreateStageFile("smb"); sErr == nil {
			_ = f.Close()
			sh = &smbHandle{
				ms:        ms,
				stageFile: sf,
				stagePath: sp,
				alias:     ms.alias,
				relPath:   sub,
				fullPath:  rel,
				osFlags:   osFlags,
			}
		}
	}
	if sh == nil {
		sh = &smbHandle{
			ms:       ms,
			file:     f,
			alias:    ms.alias,
			relPath:  sub,
			fullPath: rel,
			osFlags:  osFlags,
		}
	}
	fh := leg.nextFH.Add(1)
	leg.hMu.Lock()
	leg.byFH[fh] = sh
	leg.hMu.Unlock()

	nh := &smbNativeHandle{fh: fh, h: sh, relPath: rel, grantedAccess: grantedAccess}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	return nh, winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Open(fileName string, createOptions, grantedAccess uint32, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	if fs.unc != nil {
		return fs.unc.Open(fileName, createOptions, grantedAccess, openInfo)
	}
	leg := fs.legacy
	rel := ntToRel(fileName)
	ms, sub, isVRoot, isEntryRoot, ok := leg.resolve(rel)
	if !ok {
		return nil, winfspnative.StatusObjectNameNotFound
	}
	if isVRoot {
		openInfo.FileInfo = synthWinFileInfo(true, 0, time.Now(), false)
		openInfo.SetNormalizedName(`\`)
		return &smbNativeHandle{relPath: "/", isDir: true, isVRoot: true, lazy: true}, winfspnative.StatusSuccess
	}
	if isEntryRoot {
		if (createOptions & winfspnative.FileNonDirectoryFile) != 0 {
			return nil, winfspnative.StatusFileIsADirectory
		}
		openInfo.FileInfo = synthWinFileInfo(true, 0, time.Now(), leg.readOnly)
		openInfo.SetNormalizedName(fs.resolveNormalizedLegacyNT(rel))
		return &smbNativeHandle{relPath: rel, isDir: true, isEntryRoot: true, lazy: true}, winfspnative.StatusSuccess
	}

	ca, st := fs.statLegacyCached(rel, false)
	if st != winfspnative.StatusSuccess {
		return nil, st
	}
	if (createOptions&winfspnative.FileDirectoryFile) != 0 && !ca.IsDir {
		return nil, winfspnative.StatusNotADirectory
	}
	if (createOptions&winfspnative.FileNonDirectoryFile) != 0 && ca.IsDir {
		return nil, winfspnative.StatusFileIsADirectory
	}
	openInfo.FileInfo = cachedAttrToWinFI(&ca, leg.readOnly)
	openInfo.SetNormalizedName(fs.resolveNormalizedLegacyNT(rel))

	// Lazy handle opening: directories or metadata/delete-only opens avoid opening a remote *smb2.File.
	if ca.IsDir || (grantedAccess != 0 && (grantedAccess&ntDataAccessMask) == 0) {
		nh := &smbNativeHandle{
			relPath:       rel,
			isDir:         ca.IsDir,
			lazy:          true,
			grantedAccess: grantedAccess,
		}
		nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
		return nh, winfspnative.StatusSuccess
	}

	osFlags := os.O_RDONLY
	if (grantedAccess & 0x40000006) != 0 { // GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA
		if leg.readOnly {
			return nil, winfspnative.StatusMediaWriteProtected
		}
		osFlags = os.O_RDWR
	}

	// Serve read-only open of pending background upload straight from local stage file.
	if osFlags == os.O_RDONLY {
		if pend, found := leg.uploader.LookupPending(leg.driveID, rel); found {
			if sf, sErr := os.Open(pend.StagePath); sErr == nil {
				sh := &smbHandle{
					ms:            ms,
					stageFile:     sf,
					stagePath:     pend.StagePath,
					stageReadOnly: true,
					alias:         ms.alias,
					relPath:       sub,
					fullPath:      rel,
					osFlags:       osFlags,
				}
				fh := leg.nextFH.Add(1)
				leg.hMu.Lock()
				leg.byFH[fh] = sh
				leg.hMu.Unlock()
				return &smbNativeHandle{fh: fh, h: sh, relPath: rel, grantedAccess: grantedAccess}, winfspnative.StatusSuccess
			}
		}
	}

	gen := leg.currentConnGen()
	f, err := ms.share.OpenFile(sub, osFlags, 0666)
	if err != nil && isSMBConnErr(err) && leg.reconnect(gen, err) == nil {
		if ms2, sub2, _, _, ok2 := leg.resolve(rel); ok2 && ms2 != nil {
			ms, sub = ms2, sub2
			f, err = ms.share.OpenFile(sub, osFlags, 0666)
		}
	}
	if err != nil {
		return nil, mapOSFileErrToNTSTATUS(err)
	}
	sh := &smbHandle{
		ms:       ms,
		file:     f,
		alias:    ms.alias,
		relPath:  sub,
		fullPath: rel,
		osFlags:  osFlags,
		ver:      FileVersion{MtimeNs: ca.ModifyTimeNs, Size: ca.Size, Valid: !ca.IsDir},
	}
	fh := leg.nextFH.Add(1)
	leg.hMu.Lock()
	leg.byFH[fh] = sh
	leg.hMu.Unlock()

	nh := &smbNativeHandle{fh: fh, h: sh, relPath: rel, grantedAccess: grantedAccess}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	return nh, winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Overwrite(ctx interface{}, fileAttrs uint32, replaceAttrs bool, allocationSize uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.Overwrite(ctx, fileAttrs, replaceAttrs, allocationSize, fi)
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	if leg.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot || nh.isDir {
		return winfspnative.StatusAccessDenied
	}
	if nh.h != nil {
		if rc := leg.Truncate(nh.relPath, 0, nh.fh); rc != 0 {
			return fuseErrToNTSTATUS(rc)
		}
	} else {
		if rc := leg.Truncate(nh.relPath, 0, ^uint64(0)); rc != 0 {
			return fuseErrToNTSTATUS(rc)
		}
	}
	leg.invalidatePathCache(nh.relPath)
	*fi = synthWinFileInfo(false, 0, time.Now(), false)
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Cleanup(ctx interface{}, fileName string, flags uint32) {
	if fs.unc != nil {
		fs.unc.Cleanup(ctx, fileName, flags)
		return
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	if nh.deleteOnClose.Load() || (flags&winfspnative.CleanupDelete) != 0 {
		if nh.isVRoot || nh.isEntryRoot {
			return
		}
		leg.uploader.CancelByPath(leg.driveID, nh.relPath)
		if nh.isDir {
			leg.closeHandlesUnderPrefix(nh.relPath, true)
			leg.stageCommits.WaitPrefix(nh.relPath)
			var rc int
			for attempt := 0; attempt < 4; attempt++ {
				rc = leg.Rmdir(nh.relPath)
				if rc != -fuse.EBUSY && rc != -fuse.ENOTEMPTY && rc != -fuse.EACCES {
					break
				}
				if attempt < 3 {
					time.Sleep(50 * time.Millisecond)
				}
			}
			if rc == 0 || rc == -fuse.ENOENT {
				leg.meta.InvalidateTree(nh.relPath)
				leg.meta.PutNotFound(nh.relPath)
			}
		} else {
			leg.closeHandlesForPath(nh.relPath, true)
			leg.stageCommits.Wait(nh.relPath)
			var rc int
			for attempt := 0; attempt < 4; attempt++ {
				rc = leg.Unlink(nh.relPath)
				if rc != -fuse.EBUSY && rc != -fuse.EACCES {
					break
				}
				if attempt < 3 {
					time.Sleep(50 * time.Millisecond)
				}
			}
			if rc == 0 || rc == -fuse.ENOENT {
				leg.meta.Invalidate(nh.relPath)
				leg.meta.PutNotFound(nh.relPath)
			}
		}
		return
	}
	if nh.h != nil {
		_ = leg.commitStageHandle(nh.h)
	}
}

func (fs *SMBNativeFS) Close(ctx interface{}) {
	if fs.unc != nil {
		fs.unc.Close(ctx)
		return
	}
	nh := ctx.(*smbNativeHandle)
	if nh.h != nil {
		_ = fs.legacy.Release(nh.relPath, nh.fh)
	}
}

func (fs *SMBNativeFS) Read(ctx interface{}, buf []byte, offset uint64) (uint32, winfspnative.NTSTATUS) {
	if fs.unc != nil {
		return fs.unc.Read(ctx, buf, offset)
	}
	nh := ctx.(*smbNativeHandle)
	if nh.h == nil {
		return 0, winfspnative.StatusInvalidHandle
	}
	rc := fs.legacy.Read(nh.relPath, buf, int64(offset), nh.fh)
	if rc < 0 {
		return 0, fuseErrToNTSTATUS(rc)
	}
	if rc == 0 && len(buf) > 0 {
		return 0, winfspnative.StatusEndOfFile
	}
	return uint32(rc), winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Write(ctx interface{}, buf []byte, offset uint64, writeToEOF, constrainedIO bool, fi *winfspnative.FileInfo) (uint32, winfspnative.NTSTATUS) {
	if fs.unc != nil {
		return fs.unc.Write(ctx, buf, offset, writeToEOF, constrainedIO, fi)
	}
	nh := ctx.(*smbNativeHandle)
	if fs.legacy.readOnly {
		return 0, winfspnative.StatusMediaWriteProtected
	}
	if nh.h == nil {
		return 0, winfspnative.StatusInvalidHandle
	}
	targetOff := int64(offset)
	data := buf
	if writeToEOF || constrainedIO {
		ca, st := fs.statLegacyCached(nh.relPath, true)
		if st == winfspnative.StatusSuccess {
			if writeToEOF {
				targetOff = ca.Size
			}
			if constrainedIO {
				if targetOff >= ca.Size {
					*fi = cachedAttrToWinFI(&ca, false)
					return 0, winfspnative.StatusSuccess
				}
				rem := ca.Size - targetOff
				if int64(len(data)) > rem {
					data = data[:rem]
				}
			}
		}
	}
	rc := fs.legacy.Write(nh.relPath, data, targetOff, nh.fh)
	if rc < 0 {
		return 0, fuseErrToNTSTATUS(rc)
	}
	_ = fs.GetFileInfo(ctx, fi)
	return uint32(rc), winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Flush(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.Flush(ctx, fi)
	}
	if ctx == nil {
		return winfspnative.StatusSuccess
	}
	nh := ctx.(*smbNativeHandle)
	if nh.h != nil {
		if rc := fs.legacy.Flush(nh.relPath, nh.fh); rc != 0 {
			return fuseErrToNTSTATUS(rc)
		}
	}
	if fi != nil {
		return fs.GetFileInfo(ctx, fi)
	}
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) GetFileInfo(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.GetFileInfo(ctx, fi)
	}
	nh := ctx.(*smbNativeHandle)
	ca, st := fs.statLegacyCached(nh.relPath, false)
	if st != winfspnative.StatusSuccess {
		return st
	}
	*fi = cachedAttrToWinFI(&ca, fs.legacy.readOnly)
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) SetBasicInfo(ctx interface{}, fileAttrs uint32, ctime, atime, mtime, chgTime uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.SetBasicInfo(ctx, fileAttrs, ctime, atime, mtime, chgTime, fi)
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	if leg.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	const ntFreeze = ^uint64(0)
	var mt time.Time
	if mtime > 0 && mtime != ntFreeze {
		mt = time.Unix(0, winfspnative.FileTimeToUnixNs(mtime))
	}
	var at time.Time
	if atime > 0 && atime != ntFreeze {
		at = time.Unix(0, winfspnative.FileTimeToUnixNs(atime))
	}
	if !mt.IsZero() || !at.IsZero() {
		if mt.IsZero() {
			mt = time.Now()
		}
		if at.IsZero() {
			at = mt
		}
		leg.setActiveStageModTime(nh.relPath, mt)
		leg.uploader.UpdatePendingModTime(leg.driveID, nh.relPath, mt)
		if ms, sub, isVRoot, isEntryRoot, ok := leg.resolve(nh.relPath); ok && !isVRoot && !isEntryRoot {
			gen := leg.currentConnGen()
			if err := ms.share.Chtimes(sub, at, mt); err != nil && isSMBConnErr(err) && leg.reconnect(gen, err) == nil {
				if ms2, sub2, _, _, ok2 := leg.resolve(nh.relPath); ok2 && ms2 != nil {
					_ = ms2.share.Chtimes(sub2, at, mt)
				}
			}
		}
		leg.meta.Invalidate(nh.relPath)
	}
	return fs.GetFileInfo(ctx, fi)
}

func (fs *SMBNativeFS) SetFileSize(ctx interface{}, newSize uint64, setAllocationSize bool, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.SetFileSize(ctx, newSize, setAllocationSize, fi)
	}
	nh := ctx.(*smbNativeHandle)
	if setAllocationSize {
		return fs.GetFileInfo(ctx, fi)
	}
	fh := ^uint64(0)
	if nh.h != nil {
		fh = nh.fh
	}
	if rc := fs.legacy.Truncate(nh.relPath, int64(newSize), fh); rc != 0 {
		return fuseErrToNTSTATUS(rc)
	}
	return fs.GetFileInfo(ctx, fi)
}

func (fs *SMBNativeFS) CanDelete(ctx interface{}, fileName string) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.CanDelete(ctx, fileName)
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	if leg.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	ms, sub, isVRoot, isEntryRoot, ok := leg.resolve(rel)
	if !ok {
		return winfspnative.StatusObjectNameNotFound
	}
	if isVRoot || isEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	if nh.isDir {
		if len(leg.uploader.ListPendingInDir(leg.driveID, rel)) > 0 {
			return winfspnative.StatusDirectoryNotEmpty
		}
		entries, err := ms.share.ReadDir(sub)
		if err != nil {
			return mapOSFileErrToNTSTATUS(err)
		}
		for _, e := range entries {
			n := e.Name()
			if n != "." && n != ".." {
				return winfspnative.StatusDirectoryNotEmpty
			}
		}
	}
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) SetDelete(ctx interface{}, fileName string, deleteFile bool) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.SetDelete(ctx, fileName, deleteFile)
	}
	nh := ctx.(*smbNativeHandle)
	if fs.legacy.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	if deleteFile {
		if st := fs.CanDelete(ctx, fileName); st != winfspnative.StatusSuccess {
			return st
		}
	}
	nh.deleteOnClose.Store(deleteFile)
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) Rename(ctx interface{}, fileName, newFileName string, replaceIfExists bool) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.Rename(ctx, fileName, newFileName, replaceIfExists)
	}
	oldRel := ntToRel(fileName)
	newRel := ntToRel(newFileName)
	rc := fs.legacy.Rename(oldRel, newRel)
	if rc != 0 {
		return fuseErrToNTSTATUS(rc)
	}
	nh := ctx.(*smbNativeHandle)
	nh.relPath = newRel
	return winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) GetDirInfoByName(ctx interface{}, fileName string) (winfspnative.DirEntry, winfspnative.NTSTATUS) {
	if fs.unc != nil {
		return fs.unc.GetDirInfoByName(ctx, fileName)
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	if nh.isVRoot {
		leg.connMu.RLock()
		ms, ok := leg.byAliasLow[strings.ToLower(fileName)]
		leg.connMu.RUnlock()
		if !ok {
			return winfspnative.DirEntry{}, winfspnative.StatusObjectNameNotFound
		}
		return winfspnative.DirEntry{
			Name: ms.alias,
			Info: synthWinFileInfo(true, 0, time.Now(), leg.readOnly),
		}, winfspnative.StatusSuccess
	}
	childRel := path.Join(nh.relPath, strings.ReplaceAll(fileName, `\`, "/"))
	ca, st := fs.statLegacyCached(childRel, false)
	if st != winfspnative.StatusSuccess {
		return winfspnative.DirEntry{}, st
	}
	return winfspnative.DirEntry{
		Name: ca.Name,
		Info: cachedAttrToWinFI(&ca, leg.readOnly),
	}, winfspnative.StatusSuccess
}

func (fs *SMBNativeFS) ReadDirectory(ctx interface{}, pattern, marker string, addFn func(name string, fi winfspnative.FileInfo) bool) winfspnative.NTSTATUS {
	if fs.unc != nil {
		return fs.unc.ReadDirectory(ctx, pattern, marker, addFn)
	}
	nh := ctx.(*smbNativeHandle)
	leg := fs.legacy
	ms, sub, isVRoot, _, ok := leg.resolve(nh.relPath)
	if !ok {
		return winfspnative.StatusObjectNameNotFound
	}
	skip := marker != ""
	shouldEmit := func(name string) bool {
		if !skip {
			return true
		}
		if strings.EqualFold(name, marker) {
			skip = false
		}
		return false
	}

	if isVRoot {
		now := time.Now()
		for _, m := range leg.snapshotShares() {
			if shouldEmit(m.alias) && !addFn(m.alias, synthWinFileInfo(true, 0, now, leg.readOnly)) {
				return winfspnative.StatusSuccess
			}
		}
		return winfspnative.StatusSuccess
	}

	var entries []CachedAttr
	if cached, hit := leg.meta.GetDir(nh.relPath); hit {
		entries = cached
	} else {
		gen := leg.currentConnGen()
		raw, err := ms.share.ReadDir(sub)
		if err != nil && isSMBConnErr(err) && leg.reconnect(gen, err) == nil {
			if ms2, sub2, _, _, ok2 := leg.resolve(nh.relPath); ok2 && ms2 != nil {
				raw, err = ms2.share.ReadDir(sub2)
			}
		}
		if err != nil {
			return mapOSFileErrToNTSTATUS(err)
		}
		for _, e := range raw {
			n := e.Name()
			if n == "" || n == "." || n == ".." {
				continue
			}
			entries = append(entries, CachedAttr{
				Name:         n,
				IsDir:        e.IsDir(),
				Size:         e.Size(),
				ModifyTimeNs: e.ModTime().UnixNano(),
			})
		}
		leg.meta.PutDir(nh.relPath, entries)
	}

	if nh.relPath != "/" {
		dotInfo := synthWinFileInfo(true, 0, time.Now(), leg.readOnly)
		if shouldEmit(".") && !addFn(".", dotInfo) {
			return winfspnative.StatusSuccess
		}
		if shouldEmit("..") && !addFn("..", dotInfo) {
			return winfspnative.StatusSuccess
		}
	}

	pendingList := leg.uploader.ListPendingInDir(leg.driveID, nh.relPath)
	pendingByName := make(map[string]upload.PendingFile, len(pendingList))
	for _, p := range pendingList {
		pendingByName[strings.ToLower(p.Name)] = p
	}
	emitted := make(map[string]struct{}, len(pendingList))

	for i := range entries {
		e := &entries[i]
		low := strings.ToLower(e.Name)
		var fi winfspnative.FileInfo
		if pf, isPend := pendingByName[low]; isPend {
			emitted[low] = struct{}{}
			fi = synthWinFileInfo(false, pf.Size, pf.ModTime, leg.readOnly)
		} else {
			fi = cachedAttrToWinFI(e, leg.readOnly)
		}
		if shouldEmit(e.Name) && !addFn(e.Name, fi) {
			return winfspnative.StatusSuccess
		}
	}
	for _, pf := range pendingList {
		if _, done := emitted[strings.ToLower(pf.Name)]; done {
			continue
		}
		if shouldEmit(pf.Name) && !addFn(pf.Name, synthWinFileInfo(false, pf.Size, pf.ModTime, leg.readOnly)) {
			return winfspnative.StatusSuccess
		}
	}
	_ = io.EOF
	_ = applog.Info
	return winfspnative.StatusSuccess
}

func fuseErrToNTSTATUS(rc int) winfspnative.NTSTATUS {
	switch -rc {
	case 0:
		return winfspnative.StatusSuccess
	case 2: // ENOENT
		return winfspnative.StatusObjectNameNotFound
	case 13: // EACCES
		return winfspnative.StatusAccessDenied
	case 16: // EBUSY
		return winfspnative.StatusSharingViolation
	case 17: // EEXIST
		return winfspnative.StatusObjectNameCollision
	case 20: // ENOTDIR
		return winfspnative.StatusNotADirectory
	case 21: // EISDIR
		return winfspnative.StatusFileIsADirectory
	case 22: // EINVAL
		return winfspnative.StatusInvalidParameter
	case 28: // ENOSPC
		return winfspnative.StatusDiskFull
	case 30: // EROFS
		return winfspnative.StatusMediaWriteProtected
	case 39, 41: // ENOTEMPTY (Linux/Windows variants)
		return winfspnative.StatusDirectoryNotEmpty
	case 9: // EBADF
		return winfspnative.StatusInvalidHandle
	default:
		return winfspnative.StatusInternalError
	}
}
