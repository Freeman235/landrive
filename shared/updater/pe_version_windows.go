//go:build windows

package updater

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	modVersion                  = syscall.NewLazyDLL("version.dll")
	procGetFileVersionInfoSizeW = modVersion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = modVersion.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = modVersion.NewProc("VerQueryValueW")
)

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

// readPEFileVersion reads VS_FIXEDFILEINFO from a Windows PE executable (.exe) via version.dll.
func readPEFileVersion(path string) (string, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSizeW.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&handle)))
	if sz == 0 {
		return "", errors.New("file has no PE version info")
	}
	buf := make([]byte, sz)
	ok, _, _ := procGetFileVersionInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		sz,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if ok == 0 {
		return "", errors.New("GetFileVersionInfoW failed")
	}
	subBlock, _ := syscall.UTF16PtrFromString(`\`)
	var infoPtr uintptr
	var infoLen uint32
	ok, _, _ = procVerQueryValueW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subBlock)),
		uintptr(unsafe.Pointer(&infoPtr)),
		uintptr(unsafe.Pointer(&infoLen)),
	)
	if ok == 0 || infoPtr == 0 || infoLen < uint32(unsafe.Sizeof(vsFixedFileInfo{})) {
		return "", errors.New("VerQueryValueW failed")
	}
	fi := (*vsFixedFileInfo)(unsafe.Pointer(infoPtr))
	if fi.Signature != 0xFEEF04BD {
		return "", errors.New("invalid VS_FIXEDFILEINFO signature")
	}
	ms, ls := fi.FileVersionMS, fi.FileVersionLS
	if ms == 0 && ls == 0 {
		ms, ls = fi.ProductVersionMS, fi.ProductVersionLS
	}
	if ms == 0 && ls == 0 {
		return "", errors.New("zero PE version")
	}
	major := ms >> 16
	minor := ms & 0xFFFF
	patch := ls >> 16
	return fmt.Sprintf("%d.%d.%d", major, minor, patch), nil
}
