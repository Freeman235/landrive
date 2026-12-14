//go:build windows

package winfs

import (
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cchRmSessionKey = 32
	cchRmMaxAppName = 255
	cchRmMaxSvcName = 63
)

var (
	modRstrtmgr            = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession     = modRstrtmgr.NewProc("RmStartSession")
	procRmRegisterResource = modRstrtmgr.NewProc("RmRegisterResources")
	procRmGetList          = modRstrtmgr.NewProc("RmGetList")
	procRmEndSession       = modRstrtmgr.NewProc("RmEndSession")
)

type rmUniqueProcess struct {
	dwProcessId      uint32
	ProcessStartTime windows.Filetime
}

type rmProcessInfo struct {
	Process             rmUniqueProcess
	strAppName          [cchRmMaxAppName + 1]uint16
	strServiceShortName [cchRmMaxSvcName + 1]uint16
	ApplicationType     uint32
	AppStatus           uint32
	TSSessionId         uint32
	bRestartable        int32
}

// HostLockProcess represents a local Windows process holding a lock on a host file (read-only inspection).
type HostLockProcess struct {
	PID         uint32 `json:"pid"`
	AppName     string `json:"app_name"`
	ServiceName string `json:"service_name,omitempty"`
	AppType     string `json:"app_type"`
}

// QueryLockingProcesses calls rstrtmgr.dll (Restart Manager API) strictly in read-only mode (SPEC 5.2 & 9.3).
// It never terminates or signals local processes to avoid AV heuristic false positives.
func QueryLockingProcesses(targetPath string) ([]HostLockProcess, error) {
	absPath, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return nil, err
	}
	filePtr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return nil, err
	}

	var sessionHandle uint32
	var sessionKey [cchRmSessionKey + 1]uint16

	r0, _, _ := procRmStartSession.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		0,
		uintptr(unsafe.Pointer(&sessionKey[0])),
	)
	if r0 != 0 {
		return nil, fmt.Errorf("RmStartSession error code %d", r0)
	}
	defer procRmEndSession.Call(uintptr(sessionHandle))

	files := []*uint16{filePtr}
	r1, _, _ := procRmRegisterResource.Call(
		uintptr(sessionHandle),
		1,
		uintptr(unsafe.Pointer(&files[0])),
		0, 0,
		0, 0,
	)
	if r1 != 0 {
		return nil, fmt.Errorf("RmRegisterResources error code %d", r1)
	}

	var needed uint32
	var count uint32
	var rebootReasons uint32

	r2, _, _ := procRmGetList.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&count)),
		0,
		uintptr(unsafe.Pointer(&rebootReasons)),
	)
	if r2 == 0 || needed == 0 {
		return []HostLockProcess{}, nil
	}
	if windows.Errno(r2) != windows.ERROR_MORE_DATA {
		return nil, fmt.Errorf("RmGetList probe error code %d", r2)
	}

	count = needed
	infos := make([]rmProcessInfo, count)
	r3, _, _ := procRmGetList.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&infos[0])),
		uintptr(unsafe.Pointer(&rebootReasons)),
	)
	if r3 != 0 {
		return nil, fmt.Errorf("RmGetList fetch error code %d", r3)
	}

	result := make([]HostLockProcess, 0, count)
	for i := uint32(0); i < count; i++ {
		info := &infos[i]
		result = append(result, HostLockProcess{
			PID:         info.Process.dwProcessId,
			AppName:     windows.UTF16ToString(info.strAppName[:]),
			ServiceName: windows.UTF16ToString(info.strServiceShortName[:]),
			AppType:     formatRmAppType(info.ApplicationType),
		})
	}
	return result, nil
}

func formatRmAppType(t uint32) string {
	switch t {
	case 1:
		return "MainWindow"
	case 2:
		return "OtherWindow"
	case 3:
		return "Service"
	case 4:
		return "Explorer"
	case 5:
		return "Console"
	case 1000:
		return "Critical"
	default:
		return "Unknown"
	}
}
