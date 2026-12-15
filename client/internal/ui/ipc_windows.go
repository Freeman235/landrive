//go:build windows

package ui

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/client/internal/vfs"
)

const inspectPipeName = `\\.\pipe\LanDriveClientIPC`

var (
	procCreateNamedPipeW = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectPipe   = modKernel32.NewProc("DisconnectNamedPipe")
)

const (
	pipeAccessInbound   = 0x00000001
	pipeTypeMessage     = 0x00000004
	pipeReadmodeMessage = 0x00000002
	pipeWait            = 0x00000000
)

// SendInspectLockIPC sends a file path from Explorer context menu (--inspect-lock "%1") to the running tray instance.
func SendInspectLockIPC(targetPath string) error {
	namePtr, err := windows.UTF16PtrFromString(inspectPipeName)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		namePtr,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return fmt.Errorf("未检测到正在运行的 LanDrive 客户端托盘进程")
	}
	defer windows.CloseHandle(h)

	msg := []byte(targetPath)
	var written uint32
	return windows.WriteFile(h, msg, &written, nil)
}

// StartInspectPipeServer listens on \\.\pipe\LanDriveClientIPC for Explorer context-menu inspect requests.
func StartInspectPipeServer(mgr *vfs.MountManager) {
	go func() {
		namePtr, err := windows.UTF16PtrFromString(inspectPipeName)
		if err != nil {
			return
		}
		for {
			pipeHandle, _, _ := procCreateNamedPipeW.Call(
				uintptr(unsafe.Pointer(namePtr)),
				pipeAccessInbound,
				pipeTypeMessage|pipeReadmodeMessage|pipeWait,
				4,
				4096,
				4096,
				0,
				0,
			)
			h := windows.Handle(pipeHandle)
			if h == windows.InvalidHandle || h == 0 {
				return
			}

			r, _, _ := procConnectNamedPipe.Call(uintptr(h), 0)
			if r != 0 || windows.GetLastError() == windows.ERROR_PIPE_CONNECTED {
				buf := make([]byte, 4096)
				var n uint32
				if err := windows.ReadFile(h, buf, &n, nil); err == nil && n > 0 {
					targetPath := strings.TrimSpace(string(buf[:n]))
					go HandleInspectLockPath(mgr, targetPath)
				}
				procDisconnectPipe.Call(uintptr(h))
			}
			_ = windows.CloseHandle(h)
		}
	}()
}
