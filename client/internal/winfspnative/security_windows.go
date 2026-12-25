//go:build windows

package winfspnative

import (
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sddlRevision1 = 1
	// DefaultSDDLRW grants Full Access to SYSTEM (SY), Administrators (BA), and Authenticated Users (AU).
	// WinFsp Native API passes the raw self-relative SD straight to kernel SeAccessCheck, so explicit
	// Owner (O:BA) and Group (G:SY) SIDs are mandatory to avoid STATUS_INVALID_SECURITY_DESCR (Win32 1338).
	DefaultSDDLRW = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;AU)"
	// DefaultSDDLRO grants Read+Execute to SYSTEM (SY), Administrators (BA), and Authenticated Users (AU).
	DefaultSDDLRO = "O:BAG:SYD:P(A;;FRFX;;;SY)(A;;FRFX;;;BA)(A;;FRFX;;;AU)"
)

var (
	modAdvapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procConvertStringSDToSDW     = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

	sdCacheOnce sync.Once
	sdRWBytes   []byte
	sdROBytes   []byte
	sdInitErr   error
)

func compileSDDL(sddl string) ([]byte, error) {
	sddlPtr, err := windows.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var sdPtr uintptr
	var sdLen uint32
	r1, _, e1 := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sdPtr)),
		uintptr(unsafe.Pointer(&sdLen)),
	)
	if r1 == 0 || sdPtr == 0 || sdLen == 0 {
		return nil, fmt.Errorf("winfspnative: ConvertStringSecurityDescriptorToSecurityDescriptorW(%q) failed: %v", sddl, e1)
	}
	defer procLocalFree.Call(sdPtr)

	out := make([]byte, sdLen)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(sdPtr)), sdLen))
	return out, nil
}

func ensureSecurityDescriptors() error {
	sdCacheOnce.Do(func() {
		rw, err := compileSDDL(DefaultSDDLRW)
		if err != nil {
			sdInitErr = err
			return
		}
		ro, err := compileSDDL(DefaultSDDLRO)
		if err != nil {
			sdInitErr = err
			return
		}
		sdRWBytes = rw
		sdROBytes = ro
	})
	return sdInitErr
}

// GetCachedSecurityDescriptor returns a cached self-relative binary security descriptor for RW or RO mounts.
func GetCachedSecurityDescriptor(readOnly bool) ([]byte, error) {
	if err := ensureSecurityDescriptors(); err != nil {
		return nil, err
	}
	if readOnly {
		return sdROBytes, nil
	}
	return sdRWBytes, nil
}

// CopySecurityDescriptor writes a binary SD into a WinFsp output buffer, honoring *pSize size queries.
func CopySecurityDescriptor(sd []byte, dst uintptr, pSize uintptr) NTSTATUS {
	if pSize == 0 {
		return StatusSuccess
	}
	sizePtr := (*uintptr)(unsafe.Pointer(pSize))
	if len(sd) == 0 {
		*sizePtr = 0
		return StatusSuccess
	}
	if *sizePtr < uintptr(len(sd)) {
		*sizePtr = uintptr(len(sd))
		return StatusBufferOverflow
	}
	*sizePtr = uintptr(len(sd))
	if dst != 0 {
		out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), len(sd))
		copy(out, sd)
	}
	return StatusSuccess
}
