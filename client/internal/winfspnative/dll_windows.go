//go:build windows

package winfspnative

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modKernel32   = windows.NewLazySystemDLL("kernel32.dll")
	procSetDllDir = modKernel32.NewProc("SetDllDirectoryW")
	procLocalFree = modKernel32.NewProc("LocalFree")

	dllLoadOnce sync.Once
	dllLoadErr  error
	modWinFsp   *windows.LazyDLL

	procFspFSCreate             *windows.LazyProc
	procFspFSDelete             *windows.LazyProc
	procFspFSSetMountPoint      *windows.LazyProc
	procFspFSRemoveMountPoint   *windows.LazyProc
	procFspFSStartDispatcher    *windows.LazyProc
	procFspFSStopDispatcher     *windows.LazyProc
	procFspFSAddDirInfo         *windows.LazyProc
	procFspFSFindReparsePoint   *windows.LazyProc
	procFspFSSetOpGuardStrategy *windows.LazyProc
	procFspFSSetDebugLogF       *windows.LazyProc
)

// FindDLLPath locates winfsp-x64.dll via registry (InstallDir / SxsDir) or standard Program Files paths.
func FindDLLPath() string {
	regPaths := []string{
		`SOFTWARE\WOW6432Node\WinFsp`,
		`SOFTWARE\WinFsp`,
	}
	for _, rp := range regPaths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, rp, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dir, _, err2 := k.GetStringValue("InstallDir")
		sxs, _, err3 := k.GetStringValue("SxsDir")
		k.Close()
		if err2 == nil && dir != "" {
			cand := filepath.Join(dir, "bin", "winfsp-x64.dll")
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
		if err3 == nil && sxs != "" {
			cand := filepath.Join(sxs, "bin", "winfsp-x64.dll")
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
	}
	candidates := []string{
		`C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll`,
		`C:\Program Files\WinFsp\bin\winfsp-x64.dll`,
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}

// EnsureLoaded binds winfsp-x64.dll and its exported functions once per process.
func EnsureLoaded() error {
	dllLoadOnce.Do(func() {
		dllPath := FindDLLPath()
		if dllPath == "" {
			dllLoadErr = fmt.Errorf("winfspnative: winfsp-x64.dll not found")
			return
		}
		if dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(dllPath)); err == nil {
			procSetDllDir.Call(uintptr(unsafe.Pointer(dirPtr)))
		}
		modWinFsp = windows.NewLazyDLL(dllPath)
		if err := modWinFsp.Load(); err != nil {
			dllLoadErr = fmt.Errorf("winfspnative: load %s failed: %w", dllPath, err)
			return
		}
		procFspFSCreate = modWinFsp.NewProc("FspFileSystemCreate")
		procFspFSDelete = modWinFsp.NewProc("FspFileSystemDelete")
		procFspFSSetMountPoint = modWinFsp.NewProc("FspFileSystemSetMountPoint")
		procFspFSRemoveMountPoint = modWinFsp.NewProc("FspFileSystemRemoveMountPoint")
		procFspFSStartDispatcher = modWinFsp.NewProc("FspFileSystemStartDispatcher")
		procFspFSStopDispatcher = modWinFsp.NewProc("FspFileSystemStopDispatcher")
		procFspFSAddDirInfo = modWinFsp.NewProc("FspFileSystemAddDirInfo")
		procFspFSFindReparsePoint = modWinFsp.NewProc("FspFileSystemFindReparsePoint")
		procFspFSSetOpGuardStrategy = modWinFsp.NewProc("FspFileSystemSetOperationGuardStrategy")
		procFspFSSetDebugLogF = modWinFsp.NewProc("FspFileSystemSetDebugLogF")

		required := []*windows.LazyProc{
			procFspFSCreate,
			procFspFSDelete,
			procFspFSSetMountPoint,
			procFspFSRemoveMountPoint,
			procFspFSStartDispatcher,
			procFspFSStopDispatcher,
			procFspFSAddDirInfo,
		}
		for _, p := range required {
			if err := p.Find(); err != nil {
				dllLoadErr = fmt.Errorf("winfspnative: missing export %s: %w", p.Name, err)
				return
			}
		}
	})
	return dllLoadErr
}

// AddDirInfo appends a serialized FSP_FSCTL_DIR_INFO record into WinFsp's ReadDirectory output buffer.
func AddDirInfo(dirInfoBytes []byte, buf uintptr, length uint32, pBytesTransferred uintptr) bool {
	if procFspFSAddDirInfo == nil || buf == 0 || pBytesTransferred == 0 {
		return false
	}
	var ptr uintptr
	if len(dirInfoBytes) > 0 {
		ptr = uintptr(unsafe.Pointer(&dirInfoBytes[0]))
	}
	r1, _, _ := procFspFSAddDirInfo.Call(ptr, buf, uintptr(length), pBytesTransferred)
	return byte(r1) != 0
}

// AddDirInfoEOF emits the NULL EOF marker into WinFsp's ReadDirectory output buffer.
func AddDirInfoEOF(buf uintptr, length uint32, pBytesTransferred uintptr) bool {
	if procFspFSAddDirInfo == nil || buf == 0 || pBytesTransferred == 0 {
		return false
	}
	r1, _, _ := procFspFSAddDirInfo.Call(0, buf, uintptr(length), pBytesTransferred)
	return byte(r1) != 0
}
