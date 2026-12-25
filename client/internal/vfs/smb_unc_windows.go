//go:build windows

package vfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/winfspnative"
)

var (
	errSMBUncFallback = errors.New("smb unc: fallback to go-smb2 required")

	modMpr                  = windows.NewLazySystemDLL("mpr.dll")
	procWNetAddConnection2W = modMpr.NewProc("WNetAddConnection2W")
	procWNetCancelConn2W    = modMpr.NewProc("WNetCancelConnection2W")

	modKernel32SMB             = windows.NewLazySystemDLL("kernel32.dll")
	procCreateFileWSMB         = modKernel32SMB.NewProc("CreateFileW")
	procSetFileInfoByHandleSMB = modKernel32SMB.NewProc("SetFileInformationByHandle")
	procGetFileInfoByHandleSMB = modKernel32SMB.NewProc("GetFileInformationByHandleEx")
	procFindFirstFileExWSMB    = modKernel32SMB.NewProc("FindFirstFileExW")

	// Reference-counted UNC connections keyed by lowercase "\\host\share"
	uncConnRefMu sync.Mutex
	uncConnRefs  = make(map[string]int)

	// Host offline circuit-breaker registry synced with watchdog_windows.go
	uncOfflineMu  sync.RWMutex
	uncOfflineMap = make(map[string]*atomic.Bool)
)

const (
	resourceTypeDisk          uint32 = 0x00000001
	errSessionCredConflict    uint32 = 1219
	errAlreadyAssigned        uint32 = 85
	errDeviceAlreadyRem       uint32 = 1202
	errNetworkUnreachable     windows.Errno = 1231
	errHostUnreachable        windows.Errno = 1232
	errConnectionAborted      windows.Errno = 1236
	errBadNetPath             windows.Errno = 53
	errUnexpNetErr            windows.Errno = 59
	errNetNameDeleted         windows.Errno = 64
	errBadNetName             windows.Errno = 67
	errSemTimeout             windows.Errno = 121
	errReqNotAccepted         windows.Errno = 71
	errInvalidFunction        windows.Errno = 1

	smbFileBasicInfoClass            = 0
	smbFileStandardInfoClass         = 1
	smbFileDispositionInfoClass      = 4
	smbFileAllocationInfoClass       = 5
	smbFileEndOfFileInfoClass        = 6
	smbFileIdBothDirInfoClass        = 10
	smbFileIdBothDirRestartInfoClass = 11
	smbFileDispositionInfoExClass    = 21
	smbFileDispositionDelete         = 0x00000001
	smbFileDispositionPosix          = 0x00000002
	smbFileAttrCreateMask            = 0x00007FFF
	smbFindExInfoBasic               = 1
	smbFindExSearchNameMatch         = 0
	smbFindFirstExLargeFetch         = 2

	smbFileWriteAttributes uint32 = 0x00000100
	smbFileListDirectory   uint32 = 0x00000001
	smbSynchronize         uint32 = 0x00100000
	smbDeleteAccess        uint32 = 0x00010000
)

type netResourceW struct {
	Scope       uint32
	Type        uint32
	DisplayType uint32
	Usage       uint32
	LocalName   *uint16
	RemoteName  *uint16
	Comment     *uint16
	Provider    *uint16
}

type smbFileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	Reserved       uint32
}

type smbFileStandardInfo struct {
	AllocationSize int64
	EndOfFile      int64
	NumberOfLinks  uint32
	DeletePending  uint8
	Directory      uint8
	Reserved       uint16
}

type smbFileAllocationInfo struct {
	AllocationSize int64
}

type smbFileEndOfFileInfo struct {
	EndOfFile int64
}

type smbFileDispositionInfo struct {
	DeleteFile uint8
}

type smbFileDispositionInfoEx struct {
	Flags uint32
}

func getHostOfflineFlag(host string) *atomic.Bool {
	key := strings.ToLower(strings.TrimSpace(host))
	uncOfflineMu.RLock()
	f, ok := uncOfflineMap[key]
	uncOfflineMu.RUnlock()
	if ok {
		return f
	}
	uncOfflineMu.Lock()
	f, ok = uncOfflineMap[key]
	if !ok {
		f = &atomic.Bool{}
		uncOfflineMap[key] = f
	}
	uncOfflineMu.Unlock()
	return f
}

// setSMBUncHostOffline updates the circuit-breaker state for a NAS host (called from watchdog).
func setSMBUncHostOffline(host string, offline bool) {
	if strings.TrimSpace(host) == "" {
		return
	}
	getHostOfflineFlag(host).Store(offline)
}

func isSMBUncHostOffline(host string) bool {
	if strings.TrimSpace(host) == "" {
		return false
	}
	return getHostOfflineFlag(host).Load()
}

type smbUncShareEntry struct {
	alias     string
	shareName string
	subPath   string // cleaned forward-slash relative path inside share, or ""
	uncRoot   string // \\host\share
	extRoot   string // \\?\UNC\host\share[\subPath]
	ownsConn  bool
}

type smbUncHandle struct {
	h             windows.Handle
	share         *smbUncShareEntry
	relPath       string // virtual VFS path (e.g. /128G SSD/a.txt or /a.txt)
	extPath       string // full \\?\UNC\... path
	isDir         bool
	isVRoot       bool
	isEntryRoot   bool
	grantedAccess uint32
	deleteOnClose atomic.Bool
	enumMu        sync.Mutex
	enumStarted   bool
	closed        atomic.Bool
}

type smbUncBackend struct {
	driveID         string
	volName         string
	host            string
	port            int
	domain          string
	username        string
	password        string
	readOnly        bool
	singleShareRoot bool

	offlineFlag  *atomic.Bool
	probingNet   atomic.Bool
	shares       []*smbUncShareEntry
	byAliasLow   map[string]*smbUncShareEntry
	connectedUNC []string
	closeOnce    sync.Once
}

func shouldUseSMBNativeUNC(cfg *config.DriveConfig) bool {
	if strings.TrimSpace(os.Getenv("LANDRIVE_SMB_FORCE_GOSMB2")) == "1" {
		return false
	}
	if strings.TrimSpace(os.Getenv("LANDRIVE_SMB_FORCE_UNC")) == "1" {
		return true
	}
	return cfg != nil && cfg.UseNativeUNC
}

func formatUNCUsername(domain, user string) string {
	d := strings.TrimSpace(domain)
	u := strings.TrimSpace(user)
	if u == "" {
		return ""
	}
	if d != "" && !strings.Contains(u, `\`) && !strings.Contains(u, "@") {
		return d + `\` + u
	}
	return u
}

func buildExtendedUNCPath(host, shareName, subPath, rel string) (string, bool) {
	if strings.TrimSpace(host) == "" || strings.TrimSpace(shareName) == "" {
		return "", false
	}
	parts := make([]string, 0, 8)
	appendSafe := func(raw string) bool {
		if raw == "" || raw == "." {
			return true
		}
		if strings.ContainsAny(raw, ":\x00") {
			return false
		}
		norm := strings.ReplaceAll(raw, `\`, "/")
		for _, seg := range strings.Split(norm, "/") {
			if seg == "" || seg == "." {
				continue
			}
			if seg == ".." {
				return false
			}
			parts = append(parts, seg)
		}
		return true
	}
	if !appendSafe(subPath) || !appendSafe(rel) {
		return "", false
	}
	base := `\\?\UNC\` + strings.TrimSpace(host) + `\` + strings.TrimSpace(shareName)
	if len(parts) == 0 {
		return base, true
	}
	return base + `\` + strings.Join(parts, `\`), true
}

func newSMBUncBackend(cfg *config.DriveConfig) (*smbUncBackend, error) {
	port := cfg.Port
	if port <= 0 {
		port = 445
	}
	if port != 445 {
		return nil, fmt.Errorf("%w: non-standard port %d", errSMBUncFallback, port)
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", errSMBUncFallback)
	}
	shareDefs := append([]config.SMBShareMount(nil), cfg.SMBShares...)
	if len(shareDefs) == 0 && strings.TrimSpace(cfg.ShareName) != "" {
		shareDefs = []config.SMBShareMount{{ShareName: strings.TrimSpace(cfg.ShareName)}}
	}
	if len(shareDefs) == 0 {
		return nil, fmt.Errorf("请至少选择或添加一个 NAS SMB 共享目录")
	}

	pwd := cfg.GetPassword()
	b := &smbUncBackend{
		driveID:         cfg.ID,
		host:            host,
		port:            port,
		domain:          cfg.Domain,
		username:        cfg.Username,
		password:        pwd,
		readOnly:        cfg.ReadOnly,
		singleShareRoot: cfg.SingleShareRoot && len(shareDefs) == 1,
		offlineFlag:     getHostOfflineFlag(host),
		byAliasLow:      make(map[string]*smbUncShareEntry, len(shareDefs)),
	}
	b.offlineFlag.Store(false)

	// Quick TCP 445 check so we never stall inside WNetAddConnection2W against an unreachable NAS.
	if !probeTCPPort(host, 445, 2500*time.Millisecond) {
		b.offlineFlag.Store(true)
		return nil, fmt.Errorf("连接 SMB 主机 %s:445 失败（主机不可达）", host)
	}

	connected := make(map[string]bool)
	rollback := func() {
		for _, unc := range b.connectedUNC {
			releaseUNCConnection(unc)
		}
		b.connectedUNC = nil
	}

	userFull := formatUNCUsername(cfg.Domain, cfg.Username)
	for _, sd := range shareDefs {
		sName, subPath, alias := normalizeSMBShareMount(sd.ShareName, sd.SubPath, sd.Alias)
		if sName == "" {
			continue
		}
		uncRoot := `\\` + host + `\` + sName
		uncKey := strings.ToLower(uncRoot)
		if !connected[uncKey] {
			code := addUNCConnection(uncRoot, userFull, pwd)
			if code != 0 {
				rollback()
				if code == errSessionCredConflict {
					applog.Warn("SMB", cfg.ID, "Windows 原生 UNC 挂载 %s 检测到同 IP 多账号冲突 (错误 1219)，自动回退 go-smb2 后端", uncRoot)
					return nil, fmt.Errorf("%w: error 1219", errSMBUncFallback)
				}
				if code == uint32(windows.ERROR_LOGON_FAILURE) || code == uint32(windows.ERROR_ACCESS_DENIED) || code == uint32(windows.ERROR_INVALID_PASSWORD) {
					return nil, fmt.Errorf("SMB 认证失败 (Win32 错误 %d)", code)
				}
				applog.Warn("SMB", cfg.ID, "WNetAddConnection2W 连接 %s 失败 (错误 %d)，尝试回退 go-smb2 后端", uncRoot, code)
				return nil, fmt.Errorf("%w: WNetAddConnection2W code=%d", errSMBUncFallback, code)
			}
			connected[uncKey] = true
			b.connectedUNC = append(b.connectedUNC, uncRoot)
		}

		extRoot, ok := buildExtendedUNCPath(host, sName, subPath, "")
		if !ok {
			rollback()
			return nil, fmt.Errorf("SMB 共享路径包含非法字符: %s/%s", sName, subPath)
		}
		rootPtr, pErr := windows.UTF16PtrFromString(extRoot)
		if pErr != nil {
			rollback()
			return nil, pErr
		}
		attrs, aErr := windows.GetFileAttributes(rootPtr)
		if aErr != nil {
			rollback()
			return nil, fmt.Errorf("无法访问 SMB 共享路径 %s: %w", uncRoot, aErr)
		}
		if (attrs & windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
			rollback()
			return nil, fmt.Errorf("SMB 路径 %s 不是目录", uncRoot)
		}

		finalAlias := alias
		if _, dup := b.byAliasLow[strings.ToLower(finalAlias)]; dup {
			cand := fmt.Sprintf("%s (%s)", alias, sName)
			if _, dup2 := b.byAliasLow[strings.ToLower(cand)]; !dup2 {
				finalAlias = cand
			} else {
				for idx := 2; ; idx++ {
					c := fmt.Sprintf("%s (%d)", alias, idx)
					if _, dupN := b.byAliasLow[strings.ToLower(c)]; !dupN {
						finalAlias = c
						break
					}
				}
			}
		}

		se := &smbUncShareEntry{
			alias:     finalAlias,
			shareName: sName,
			subPath:   subPath,
			uncRoot:   uncRoot,
			extRoot:   extRoot,
			ownsConn:  true,
		}
		b.shares = append(b.shares, se)
		b.byAliasLow[strings.ToLower(finalAlias)] = se
	}
	if len(b.shares) == 0 {
		rollback()
		return nil, fmt.Errorf("未找到有效的 SMB 共享配置")
	}
	b.singleShareRoot = cfg.SingleShareRoot && len(b.shares) == 1
	return b, nil
}

func addUNCConnection(uncRoot, userFull, password string) uint32 {
	key := strings.ToLower(uncRoot)
	uncConnRefMu.Lock()
	defer uncConnRefMu.Unlock()

	remotePtr, err := windows.UTF16PtrFromString(uncRoot)
	if err != nil {
		return uint32(windows.ERROR_INVALID_NAME)
	}
	var userPtr, pwdPtr *uint16
	if userFull != "" {
		userPtr, _ = windows.UTF16PtrFromString(userFull)
	}
	if password != "" || userFull != "" {
		pwdPtr, _ = windows.UTF16PtrFromString(password)
	}
	nr := netResourceW{
		Type:       resourceTypeDisk,
		RemoteName: remotePtr,
	}
	r1, _, _ := procWNetAddConnection2W.Call(
		uintptr(unsafe.Pointer(&nr)),
		uintptr(unsafe.Pointer(pwdPtr)),
		uintptr(unsafe.Pointer(userPtr)),
		0,
	)
	code := uint32(r1)
	if code == 0 || code == errAlreadyAssigned || code == errDeviceAlreadyRem {
		uncConnRefs[key]++
		return 0
	}
	return code
}

func releaseUNCConnection(uncRoot string) {
	key := strings.ToLower(uncRoot)
	uncConnRefMu.Lock()
	defer uncConnRefMu.Unlock()

	cnt := uncConnRefs[key]
	if cnt <= 1 {
		delete(uncConnRefs, key)
		if ptr, err := windows.UTF16PtrFromString(uncRoot); err == nil {
			procWNetCancelConn2W.Call(uintptr(unsafe.Pointer(ptr)), 0, 1)
		}
		return
	}
	uncConnRefs[key] = cnt - 1
}

func (u *smbUncBackend) isOffline() bool {
	return u.offlineFlag != nil && u.offlineFlag.Load()
}

func (u *smbUncBackend) tripOfflineProbeOnErr(err error) {
	if !isSMBWin32NetErr(err) {
		return
	}
	if !u.probingNet.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer u.probingNet.Store(false)
		alive := probeTCPPort(u.host, u.port, 1200*time.Millisecond)
		u.offlineFlag.Store(!alive)
	}()
}

func isSMBWin32NetErr(err error) bool {
	var errno windows.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case errBadNetPath, errUnexpNetErr, errNetNameDeleted, errBadNetName,
		errSemTimeout, errReqNotAccepted, errNetworkUnreachable,
		errHostUnreachable, errConnectionAborted:
		return true
	}
	return false
}

func mapWin32ToNTSTATUS(err error) winfspnative.NTSTATUS {
	if err == nil {
		return winfspnative.StatusSuccess
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_FILE_NOT_FOUND:
			return winfspnative.StatusObjectNameNotFound
		case windows.ERROR_PATH_NOT_FOUND:
			return winfspnative.StatusObjectPathNotFound
		case windows.ERROR_ACCESS_DENIED, windows.ERROR_PRIVILEGE_NOT_HELD:
			return winfspnative.StatusAccessDenied
		case windows.ERROR_WRITE_PROTECT:
			return winfspnative.StatusMediaWriteProtected
		case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION:
			return winfspnative.StatusSharingViolation
		case windows.ERROR_FILE_EXISTS, windows.ERROR_ALREADY_EXISTS:
			return winfspnative.StatusObjectNameCollision
		case windows.ERROR_DIR_NOT_EMPTY:
			return winfspnative.StatusDirectoryNotEmpty
		case windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL:
			return winfspnative.StatusDiskFull
		case windows.ERROR_INVALID_HANDLE:
			return winfspnative.StatusInvalidHandle
		case windows.ERROR_DIRECTORY:
			return winfspnative.StatusNotADirectory
		case windows.ERROR_INVALID_NAME, windows.ERROR_FILENAME_EXCED_RANGE, windows.ERROR_BAD_PATHNAME:
			return winfspnative.StatusObjectNameInvalid
		case windows.ERROR_INVALID_PARAMETER:
			return winfspnative.StatusInvalidParameter
		case windows.ERROR_NOT_SUPPORTED, errInvalidFunction:
			return winfspnative.StatusNotImplemented
		case errSemTimeout:
			return winfspnative.StatusIoTimeout
		case errBadNetPath, errUnexpNetErr, errNetNameDeleted, errBadNetName,
			errNetworkUnreachable, errHostUnreachable, errConnectionAborted:
			return winfspnative.StatusNetworkUnreachable
		}
	}
	return winfspnative.StatusInternalError
}

func (u *smbUncBackend) resolve(p string) (se *smbUncShareEntry, subRel string, extPath string, isVRoot bool, isEntryRoot bool, ok bool) {
	cleaned := ntToRel(p)
	rel := strings.TrimPrefix(cleaned, "/")
	if u.singleShareRoot && len(u.shares) == 1 {
		se = u.shares[0]
		if rel == "" {
			return se, "", se.extRoot, false, true, true
		}
		ep, valid := buildExtendedUNCPath(u.host, se.shareName, se.subPath, rel)
		if !valid {
			return nil, "", "", false, false, false
		}
		return se, rel, ep, false, false, true
	}
	if rel == "" {
		return nil, "", "", true, false, true
	}
	parts := strings.SplitN(rel, "/", 2)
	se, exists := u.byAliasLow[strings.ToLower(parts[0])]
	if !exists {
		return nil, "", "", false, false, false
	}
	if len(parts) == 1 || parts[1] == "" {
		return se, "", se.extRoot, false, true, true
	}
	ep, valid := buildExtendedUNCPath(u.host, se.shareName, se.subPath, parts[1])
	if !valid {
		return nil, "", "", false, false, false
	}
	return se, parts[1], ep, false, false, true
}

func (u *smbUncBackend) CloseBackend() {
	u.closeOnce.Do(func() {
		for _, unc := range u.connectedUNC {
			releaseUNCConnection(unc)
		}
		u.connectedUNC = nil
	})
}

func (u *smbUncBackend) HealthCheck() error {
	if !probeTCPPort(u.host, u.port, 1800*time.Millisecond) {
		u.offlineFlag.Store(true)
		return fmt.Errorf("SMB 主机 %s:%d 不可达", u.host, u.port)
	}
	u.offlineFlag.Store(false)
	return nil
}

func (u *smbUncBackend) GetSpaceInfo() SpaceInfo {
	if u.isOffline() {
		return SpaceInfo{Unlimited: true}
	}
	var totalBytes, freeBytes uint64
	seen := make(map[string]struct{})
	for _, se := range u.shares {
		ptr, err := windows.UTF16PtrFromString(se.extRoot)
		if err != nil {
			continue
		}
		var avail, total, free uint64
		if err := windows.GetDiskFreeSpaceEx(ptr, &avail, &total, &free); err != nil {
			u.tripOfflineProbeOnErr(err)
			continue
		}
		key := fmt.Sprintf("%d|%d", total, avail/(1024*1024*64))
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		totalBytes += total
		freeBytes += avail
	}
	if totalBytes == 0 {
		return SpaceInfo{Unlimited: true}
	}
	var used uint64
	if totalBytes > freeBytes {
		used = totalBytes - freeBytes
	}
	return SpaceInfo{TotalBytes: totalBytes, FreeBytes: freeBytes, UsedBytes: used}
}

func (u *smbUncBackend) queryFileInfoByHandle(h windows.Handle, fi *winfspnative.FileInfo) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	isDir := (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	var size, alloc uint64
	if !isDir {
		size = uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
		alloc = ((size + 4095) / 4096) * 4096
	}
	attrs := info.FileAttributes
	if u.readOnly && !isDir {
		attrs |= winAttrReadonly
	}
	chgTime := uint64(info.LastWriteTime.HighDateTime)<<32 | uint64(info.LastWriteTime.LowDateTime)
	if procGetFileInfoByHandleSMB.Find() == nil {
		if !isDir {
			var std smbFileStandardInfo
			if r1, _, _ := procGetFileInfoByHandleSMB.Call(uintptr(h), smbFileStandardInfoClass, uintptr(unsafe.Pointer(&std)), unsafe.Sizeof(std)); r1 != 0 && std.AllocationSize >= 0 {
				alloc = uint64(std.AllocationSize)
			}
		}
		var bi smbFileBasicInfo
		if r1, _, _ := procGetFileInfoByHandleSMB.Call(uintptr(h), smbFileBasicInfoClass, uintptr(unsafe.Pointer(&bi)), unsafe.Sizeof(bi)); r1 != 0 && bi.ChangeTime > 0 {
			chgTime = uint64(bi.ChangeTime)
		}
	}
	*fi = winfspnative.FileInfo{
		FileAttributes: attrs,
		AllocationSize: alloc,
		FileSize:       size,
		CreationTime:   uint64(info.CreationTime.HighDateTime)<<32 | uint64(info.CreationTime.LowDateTime),
		LastAccessTime: uint64(info.LastAccessTime.HighDateTime)<<32 | uint64(info.LastAccessTime.LowDateTime),
		LastWriteTime:  uint64(info.LastWriteTime.HighDateTime)<<32 | uint64(info.LastWriteTime.LowDateTime),
		ChangeTime:     chgTime,
		IndexNumber:    uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
	}
	return nil
}

func (u *smbUncBackend) normalizedNameFromHandle(h windows.Handle, se *smbUncShareEntry, fallbackRel string) string {
	buf := make([]uint16, 512)
	const fileNameNormalized = 0x0
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized)
		if err != nil || n == 0 {
			break
		}
		if n < uint32(len(buf)) {
			final := windows.UTF16ToString(buf[:n])
			// Strip \\?\UNC\host\share[\subPath] prefix (case-insensitive)
			cleanFinal := filepath.Clean(final)
			cleanRoot := filepath.Clean(se.extRoot)
			if rel, rErr := filepath.Rel(cleanRoot, cleanFinal); rErr == nil && !strings.HasPrefix(rel, "..") {
				var out string
				if u.singleShareRoot {
					if rel == "." || rel == "" {
						return `\`
					}
					out = `\` + rel
				} else {
					if rel == "." || rel == "" {
						return `\` + se.alias
					}
					out = `\` + se.alias + `\` + rel
				}
				return out
			}
			break
		}
		if n > 32768 {
			break
		}
		buf = make([]uint16, n+1)
	}
	return relToNT(fallbackRel)
}

func (u *smbUncBackend) setDeleteDisposition(h windows.Handle, deleteFile bool) error {
	if procSetFileInfoByHandleSMB.Find() != nil {
		return windows.ERROR_NOT_SUPPORTED
	}
	var ex smbFileDispositionInfoEx
	if deleteFile {
		ex.Flags = smbFileDispositionDelete | smbFileDispositionPosix
	}
	r1, _, e1 := procSetFileInfoByHandleSMB.Call(
		uintptr(h),
		smbFileDispositionInfoExClass,
		uintptr(unsafe.Pointer(&ex)),
		unsafe.Sizeof(ex),
	)
	if r1 != 0 {
		return nil
	}
	var errno windows.Errno
	if errors.As(e1, &errno) &&
		errno != windows.ERROR_NOT_SUPPORTED &&
		errno != windows.ERROR_INVALID_PARAMETER &&
		errno != errInvalidFunction {
		return e1
	}
	var legacy smbFileDispositionInfo
	if deleteFile {
		legacy.DeleteFile = 1
	}
	r2, _, e2 := procSetFileInfoByHandleSMB.Call(
		uintptr(h),
		smbFileDispositionInfoClass,
		uintptr(unsafe.Pointer(&legacy)),
		unsafe.Sizeof(legacy),
	)
	if r2 == 0 {
		return e2
	}
	return nil
}

func sanitizeSMBUncAccess(granted uint32, isDir bool) uint32 {
	const (
		ntStripNonACLMask uint32 = 0x010C0000 // ACCESS_SYSTEM_SECURITY | WRITE_OWNER | WRITE_DAC
		ntGenericAll      uint32 = 0x10000000
	)
	access := granted &^ ntStripNonACLMask
	if (access & ntGenericAll) != 0 {
		access &^= ntGenericAll
		access |= windows.GENERIC_READ | windows.GENERIC_WRITE | smbDeleteAccess
		if isDir {
			access |= smbSynchronize
		}
	}
	if access == 0 {
		if isDir {
			return smbFileListDirectory | smbSynchronize
		}
		return windows.GENERIC_READ
	}
	return access
}

func (u *smbUncBackend) GetVolumeInfo(vi *winfspnative.VolumeInfo) winfspnative.NTSTATUS {
	si := u.GetSpaceInfo()
	if si.Unlimited {
		vi.TotalSize = 1024 * 1024 * 1024 * 1024
		vi.FreeSize = 512 * 1024 * 1024 * 1024
	} else {
		vi.TotalSize = si.TotalBytes
		vi.FreeSize = si.FreeBytes
	}
	label := strings.TrimSpace(u.volName)
	if label == "" {
		label = "SMB"
	}
	vi.SetVolumeLabel(label)
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) GetSecurityByName(fileName string, pFileAttrs *uint32, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	_, _, extPath, isVRoot, isEntryRoot, ok := u.resolve(fileName)
	if !ok {
		return winfspnative.StatusObjectNameNotFound
	}
	if isVRoot || isEntryRoot {
		if pFileAttrs != nil {
			*pFileAttrs = winAttrDirectory
		}
		sd, err := winfspnative.GetCachedSecurityDescriptor(u.readOnly && !isVRoot)
		if err != nil {
			return winfspnative.StatusInternalError
		}
		return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
	}
	ptr, err := windows.UTF16PtrFromString(extPath)
	if err != nil {
		return winfspnative.StatusObjectNameInvalid
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	if u.readOnly && (attrs&windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
		attrs |= winAttrReadonly
	}
	if pFileAttrs != nil {
		*pFileAttrs = attrs
	}
	sd, err := winfspnative.GetCachedSecurityDescriptor(u.readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (u *smbUncBackend) GetSecurity(ctx interface{}, sdBuf uintptr, pSDSize uintptr) winfspnative.NTSTATUS {
	sd, err := winfspnative.GetCachedSecurityDescriptor(u.readOnly)
	if err != nil {
		return winfspnative.StatusInternalError
	}
	return winfspnative.CopySecurityDescriptor(sd, sdBuf, pSDSize)
}

func (u *smbUncBackend) Create(fileName string, createOptions, grantedAccess, fileAttrs uint32, allocationSize uint64, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	if u.isOffline() {
		return nil, winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return nil, winfspnative.StatusMediaWriteProtected
	}
	rel := ntToRel(fileName)
	se, _, extPath, isVRoot, isEntryRoot, ok := u.resolve(rel)
	if !ok {
		return nil, winfspnative.StatusObjectPathNotFound
	}
	if isVRoot || isEntryRoot {
		return nil, winfspnative.StatusObjectNameCollision
	}

	isDir := (createOptions & winfspnative.FileDirectoryFile) != 0
	ptr, err := windows.UTF16PtrFromString(extPath)
	if err != nil {
		return nil, winfspnative.StatusObjectNameInvalid
	}

	if isDir {
		if err := windows.CreateDirectory(ptr, nil); err != nil {
			u.tripOfflineProbeOnErr(err)
			return nil, mapWin32ToNTSTATUS(err)
		}
		access := sanitizeSMBUncAccess(grantedAccess, true)
		shareMode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
		r1, _, e1 := procCreateFileWSMB.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(access),
			uintptr(shareMode),
			0,
			uintptr(windows.OPEN_EXISTING),
			uintptr(windows.FILE_FLAG_BACKUP_SEMANTICS),
			0,
		)
		h := windows.Handle(r1)
		if h == windows.InvalidHandle || h == 0 {
			u.tripOfflineProbeOnErr(e1)
			return nil, mapWin32ToNTSTATUS(e1)
		}
		if err := u.queryFileInfoByHandle(h, &openInfo.FileInfo); err != nil {
			_ = windows.CloseHandle(h)
			return nil, mapWin32ToNTSTATUS(err)
		}
		openInfo.SetNormalizedName(u.normalizedNameFromHandle(h, se, rel))
		nh := &smbUncHandle{h: h, share: se, relPath: rel, extPath: extPath, isDir: true, grantedAccess: access}
		nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
		return nh, winfspnative.StatusSuccess
	}

	access := sanitizeSMBUncAccess(grantedAccess, false)
	if grantedAccess == 0 {
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	shareMode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	flagsAndAttrs := fileAttrs & smbFileAttrCreateMask
	if flagsAndAttrs == 0 {
		flagsAndAttrs = windows.FILE_ATTRIBUTE_NORMAL
	}
	r1, _, e1 := procCreateFileWSMB.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(access),
		uintptr(shareMode),
		0,
		uintptr(windows.CREATE_NEW),
		uintptr(flagsAndAttrs),
		0,
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle || h == 0 {
		u.tripOfflineProbeOnErr(e1)
		return nil, mapWin32ToNTSTATUS(e1)
	}
	if allocationSize > 0 && procSetFileInfoByHandleSMB.Find() == nil {
		ai := smbFileAllocationInfo{AllocationSize: int64(allocationSize)}
		procSetFileInfoByHandleSMB.Call(uintptr(h), smbFileAllocationInfoClass, uintptr(unsafe.Pointer(&ai)), unsafe.Sizeof(ai))
	}
	if err := u.queryFileInfoByHandle(h, &openInfo.FileInfo); err != nil {
		_ = windows.CloseHandle(h)
		return nil, mapWin32ToNTSTATUS(err)
	}
	openInfo.SetNormalizedName(u.normalizedNameFromHandle(h, se, rel))
	nh := &smbUncHandle{h: h, share: se, relPath: rel, extPath: extPath, isDir: false, grantedAccess: access}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	return nh, winfspnative.StatusSuccess
}

func (u *smbUncBackend) Open(fileName string, createOptions, grantedAccess uint32, openInfo *winfspnative.OpenFileInfo) (interface{}, winfspnative.NTSTATUS) {
	if u.isOffline() {
		return nil, winfspnative.StatusNetworkUnreachable
	}
	rel := ntToRel(fileName)
	se, _, extPath, isVRoot, isEntryRoot, ok := u.resolve(rel)
	if !ok {
		return nil, winfspnative.StatusObjectNameNotFound
	}
	if isVRoot {
		openInfo.FileInfo = synthWinFileInfo(true, 0, time.Now(), false)
		openInfo.SetNormalizedName(`\`)
		return &smbUncHandle{relPath: "/", isDir: true, isVRoot: true}, winfspnative.StatusSuccess
	}

	ptr, err := windows.UTF16PtrFromString(extPath)
	if err != nil {
		return nil, winfspnative.StatusObjectNameInvalid
	}
	access := sanitizeSMBUncAccess(grantedAccess, (createOptions&winfspnative.FileDirectoryFile) != 0)
	shareMode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	flagsAndAttrs := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS)
	r1, _, e1 := procCreateFileWSMB.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(access),
		uintptr(shareMode),
		0,
		uintptr(windows.OPEN_EXISTING),
		uintptr(flagsAndAttrs),
		0,
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle || h == 0 {
		u.tripOfflineProbeOnErr(e1)
		return nil, mapWin32ToNTSTATUS(e1)
	}
	if err := u.queryFileInfoByHandle(h, &openInfo.FileInfo); err != nil {
		_ = windows.CloseHandle(h)
		return nil, mapWin32ToNTSTATUS(err)
	}
	isDir := (openInfo.FileInfo.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	if (createOptions&winfspnative.FileDirectoryFile) != 0 && !isDir {
		_ = windows.CloseHandle(h)
		return nil, winfspnative.StatusNotADirectory
	}
	if (createOptions&winfspnative.FileNonDirectoryFile) != 0 && isDir {
		_ = windows.CloseHandle(h)
		return nil, winfspnative.StatusFileIsADirectory
	}
	openInfo.SetNormalizedName(u.normalizedNameFromHandle(h, se, rel))
	nh := &smbUncHandle{
		h:             h,
		share:         se,
		relPath:       rel,
		extPath:       extPath,
		isDir:         isDir,
		isEntryRoot:   isEntryRoot,
		grantedAccess: access,
	}
	nh.deleteOnClose.Store((createOptions & winfspnative.FileDeleteOnClose) != 0)
	return nh, winfspnative.StatusSuccess
}

func (u *smbUncBackend) Overwrite(ctx interface{}, fileAttrs uint32, replaceAttrs bool, allocationSize uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot || nh.isDir {
		return winfspnative.StatusAccessDenied
	}
	if procSetFileInfoByHandleSMB.Find() == nil {
		eof := smbFileEndOfFileInfo{EndOfFile: 0}
		if r1, _, e1 := procSetFileInfoByHandleSMB.Call(uintptr(nh.h), smbFileEndOfFileInfoClass, uintptr(unsafe.Pointer(&eof)), unsafe.Sizeof(eof)); r1 == 0 {
			u.tripOfflineProbeOnErr(e1)
			return mapWin32ToNTSTATUS(e1)
		}
		if fileAttrs != 0 && fileAttrs != winAttrInvalid {
			bi := smbFileBasicInfo{FileAttributes: fileAttrs & smbFileAttrCreateMask &^ windows.FILE_ATTRIBUTE_DIRECTORY}
			if bi.FileAttributes == 0 {
				bi.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
			}
			procSetFileInfoByHandleSMB.Call(uintptr(nh.h), smbFileBasicInfoClass, uintptr(unsafe.Pointer(&bi)), unsafe.Sizeof(bi))
		}
		if allocationSize > 0 {
			ai := smbFileAllocationInfo{AllocationSize: int64(allocationSize)}
			procSetFileInfoByHandleSMB.Call(uintptr(nh.h), smbFileAllocationInfoClass, uintptr(unsafe.Pointer(&ai)), unsafe.Sizeof(ai))
		}
	}
	if err := u.queryFileInfoByHandle(nh.h, fi); err != nil {
		return mapWin32ToNTSTATUS(err)
	}
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) Cleanup(ctx interface{}, fileName string, flags uint32) {
	nh := ctx.(*smbUncHandle)
	if nh.isVRoot || nh.isEntryRoot {
		return
	}
	if nh.deleteOnClose.Load() || (flags&winfspnative.CleanupDelete) != 0 {
		if !u.isOffline() && !u.readOnly && nh.h != 0 && nh.h != windows.InvalidHandle {
			if err := u.setDeleteDisposition(nh.h, true); err != nil {
				// Fallback by path if handle lacked DELETE access
				if nh.closed.CompareAndSwap(false, true) {
					_ = windows.CloseHandle(nh.h)
					nh.h = windows.InvalidHandle
				}
				if ptr, pErr := windows.UTF16PtrFromString(nh.extPath); pErr == nil {
					if nh.isDir {
						_ = windows.RemoveDirectory(ptr)
					} else {
						_ = windows.DeleteFile(ptr)
					}
				}
				return
			}
		}
		if nh.closed.CompareAndSwap(false, true) && nh.h != 0 && nh.h != windows.InvalidHandle {
			_ = windows.CloseHandle(nh.h)
			nh.h = windows.InvalidHandle
		}
	}
}

func (u *smbUncBackend) Close(ctx interface{}) {
	nh := ctx.(*smbUncHandle)
	if nh.closed.CompareAndSwap(false, true) && nh.h != 0 && nh.h != windows.InvalidHandle {
		_ = windows.CloseHandle(nh.h)
		nh.h = windows.InvalidHandle
	}
}

func (u *smbUncBackend) Read(ctx interface{}, buf []byte, offset uint64) (uint32, winfspnative.NTSTATUS) {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return 0, winfspnative.StatusNetworkUnreachable
	}
	if len(buf) == 0 {
		return 0, winfspnative.StatusSuccess
	}
	var ov windows.Overlapped
	ov.Offset = uint32(offset)
	ov.OffsetHigh = uint32(offset >> 32)
	var done uint32
	err := windows.ReadFile(nh.h, buf, &done, &ov)
	if err != nil {
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			if done == 0 {
				return 0, winfspnative.StatusEndOfFile
			}
			return done, winfspnative.StatusSuccess
		}
		u.tripOfflineProbeOnErr(err)
		return done, mapWin32ToNTSTATUS(err)
	}
	if done == 0 {
		return 0, winfspnative.StatusEndOfFile
	}
	return done, winfspnative.StatusSuccess
}

func (u *smbUncBackend) Write(ctx interface{}, buf []byte, offset uint64, writeToEOF, constrainedIO bool, fi *winfspnative.FileInfo) (uint32, winfspnative.NTSTATUS) {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return 0, winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return 0, winfspnative.StatusMediaWriteProtected
	}
	targetOff := offset
	data := buf
	if writeToEOF || constrainedIO {
		var cur winfspnative.FileInfo
		if err := u.queryFileInfoByHandle(nh.h, &cur); err != nil {
			u.tripOfflineProbeOnErr(err)
			return 0, mapWin32ToNTSTATUS(err)
		}
		if writeToEOF {
			targetOff = cur.FileSize
		}
		if constrainedIO {
			if targetOff >= cur.FileSize {
				*fi = cur
				return 0, winfspnative.StatusSuccess
			}
			rem := cur.FileSize - targetOff
			if uint64(len(data)) > rem {
				data = data[:rem]
			}
		}
	}
	var ov windows.Overlapped
	ov.Offset = uint32(targetOff)
	ov.OffsetHigh = uint32(targetOff >> 32)
	var written uint32
	if err := windows.WriteFile(nh.h, data, &written, &ov); err != nil {
		u.tripOfflineProbeOnErr(err)
		return written, mapWin32ToNTSTATUS(err)
	}
	if err := u.queryFileInfoByHandle(nh.h, fi); err != nil {
		u.tripOfflineProbeOnErr(err)
		return written, mapWin32ToNTSTATUS(err)
	}
	return written, winfspnative.StatusSuccess
}

func (u *smbUncBackend) Flush(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	if ctx == nil {
		return winfspnative.StatusSuccess
	}
	nh := ctx.(*smbUncHandle)
	if nh.isVRoot || nh.isDir {
		if fi != nil {
			return u.GetFileInfo(ctx, fi)
		}
		return winfspnative.StatusSuccess
	}
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if err := windows.FlushFileBuffers(nh.h); err != nil {
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	if fi != nil {
		return u.GetFileInfo(ctx, fi)
	}
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) GetFileInfo(ctx interface{}, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if nh.isVRoot {
		*fi = synthWinFileInfo(true, 0, time.Now(), false)
		return winfspnative.StatusSuccess
	}
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if err := u.queryFileInfoByHandle(nh.h, fi); err != nil {
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) SetBasicInfo(ctx interface{}, fileAttrs uint32, ctime, atime, mtime, chgTime uint64, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	var bi smbFileBasicInfo
	bi.CreationTime = int64(ctime)
	bi.LastAccessTime = int64(atime)
	bi.LastWriteTime = int64(mtime)
	bi.ChangeTime = int64(chgTime)
	if fileAttrs != 0 && fileAttrs != winAttrInvalid {
		clean := fileAttrs & smbFileAttrCreateMask
		if nh.isDir {
			clean = (clean | windows.FILE_ATTRIBUTE_DIRECTORY) &^ windows.FILE_ATTRIBUTE_NORMAL
		} else {
			clean &^= windows.FILE_ATTRIBUTE_DIRECTORY
			if clean == 0 {
				clean = windows.FILE_ATTRIBUTE_NORMAL
			}
		}
		bi.FileAttributes = clean
	}
	if bi.CreationTime != 0 || bi.LastAccessTime != 0 || bi.LastWriteTime != 0 || bi.ChangeTime != 0 || bi.FileAttributes != 0 {
		apply := func(h windows.Handle) error {
			r1, _, e1 := procSetFileInfoByHandleSMB.Call(uintptr(h), smbFileBasicInfoClass, uintptr(unsafe.Pointer(&bi)), unsafe.Sizeof(bi))
			if r1 == 0 {
				return e1
			}
			return nil
		}
		err := apply(nh.h)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if ptr, pErr := windows.UTF16PtrFromString(nh.extPath); pErr == nil {
				if tmp, tErr := windows.CreateFile(ptr, smbFileWriteAttributes, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0); tErr == nil {
					err = apply(tmp)
					_ = windows.CloseHandle(tmp)
				}
			}
		}
		if err != nil {
			u.tripOfflineProbeOnErr(err)
			return mapWin32ToNTSTATUS(err)
		}
	}
	return u.GetFileInfo(ctx, fi)
}

func (u *smbUncBackend) SetFileSize(ctx interface{}, newSize uint64, setAllocationSize bool, fi *winfspnative.FileInfo) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isDir {
		return winfspnative.StatusAccessDenied
	}
	if setAllocationSize {
		ai := smbFileAllocationInfo{AllocationSize: int64(newSize)}
		if r1, _, e1 := procSetFileInfoByHandleSMB.Call(uintptr(nh.h), smbFileAllocationInfoClass, uintptr(unsafe.Pointer(&ai)), unsafe.Sizeof(ai)); r1 == 0 {
			u.tripOfflineProbeOnErr(e1)
			return mapWin32ToNTSTATUS(e1)
		}
	} else {
		eof := smbFileEndOfFileInfo{EndOfFile: int64(newSize)}
		if r1, _, e1 := procSetFileInfoByHandleSMB.Call(uintptr(nh.h), smbFileEndOfFileInfoClass, uintptr(unsafe.Pointer(&eof)), unsafe.Sizeof(eof)); r1 == 0 {
			u.tripOfflineProbeOnErr(e1)
			return mapWin32ToNTSTATUS(e1)
		}
	}
	return u.GetFileInfo(ctx, fi)
}

func (u *smbUncBackend) CanDelete(ctx interface{}, fileName string) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	var fi winfspnative.FileInfo
	if err := u.queryFileInfoByHandle(nh.h, &fi); err != nil {
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	if !nh.isDir && (fi.FileAttributes&winAttrReadonly) != 0 {
		return winfspnative.StatusCannotDelete
	}
	if nh.isDir {
		empty, err := isLocalDirEmpty(nh.extPath)
		if err != nil {
			u.tripOfflineProbeOnErr(err)
			return mapWin32ToNTSTATUS(err)
		}
		if !empty {
			return winfspnative.StatusDirectoryNotEmpty
		}
	}
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) SetDelete(ctx interface{}, fileName string, deleteFile bool) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	if nh.isVRoot || nh.isEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	if err := u.setDeleteDisposition(nh.h, deleteFile); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return winfspnative.StatusCannotDelete
		}
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	nh.deleteOnClose.Store(deleteFile)
	return winfspnative.StatusSuccess
}

func (u *smbUncBackend) Rename(ctx interface{}, fileName, newFileName string, replaceIfExists bool) winfspnative.NTSTATUS {
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
	}
	if u.readOnly {
		return winfspnative.StatusMediaWriteProtected
	}
	oldRel := ntToRel(fileName)
	newRel := ntToRel(newFileName)
	oldSE, _, oldExt, oldVRoot, oldEntryRoot, ok1 := u.resolve(oldRel)
	newSE, _, newExt, newVRoot, newEntryRoot, ok2 := u.resolve(newRel)
	if !ok1 || !ok2 || oldVRoot || newVRoot || oldEntryRoot || newEntryRoot {
		return winfspnative.StatusAccessDenied
	}
	oldPtr, err1 := windows.UTF16PtrFromString(oldExt)
	newPtr, err2 := windows.UTF16PtrFromString(newExt)
	if err1 != nil || err2 != nil {
		return winfspnative.StatusObjectNameInvalid
	}
	flags := uint32(windows.MOVEFILE_COPY_ALLOWED)
	nh := ctx.(*smbUncHandle)
	if replaceIfExists && !nh.isDir {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err := windows.MoveFileEx(oldPtr, newPtr, flags); err != nil {
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	nh.share = newSE
	nh.relPath = newRel
	nh.extPath = newExt
	_ = oldSE
	return winfspnative.StatusSuccess
}

func isLocalDirEmpty(extDir string) (bool, error) {
	pat, err := windows.UTF16PtrFromString(strings.TrimRight(extDir, `\`) + `\*`)
	if err != nil {
		return false, err
	}
	var fd windows.Win32finddata
	h, err := findFirstFileFastSMB(pat, &fd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return true, nil
		}
		return false, err
	}
	defer windows.FindClose(h)
	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if name != "." && name != ".." {
			return false, nil
		}
		if err := windows.FindNextFile(h, &fd); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return true, nil
			}
			return false, err
		}
	}
}

func findFirstFileFastSMB(patPtr *uint16, fd *windows.Win32finddata) (windows.Handle, error) {
	if procFindFirstFileExWSMB.Find() == nil {
		r1, _, e1 := procFindFirstFileExWSMB.Call(
			uintptr(unsafe.Pointer(patPtr)),
			uintptr(smbFindExInfoBasic),
			uintptr(unsafe.Pointer(fd)),
			uintptr(smbFindExSearchNameMatch),
			0,
			uintptr(smbFindFirstExLargeFetch),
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

func findDataToFileInfo(fd *windows.Win32finddata, readOnly bool) winfspnative.FileInfo {
	isDir := (fd.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	var sz, alloc uint64
	if !isDir {
		sz = uint64(fd.FileSizeHigh)<<32 | uint64(fd.FileSizeLow)
		alloc = ((sz + 4095) / 4096) * 4096
	}
	attrs := fd.FileAttributes
	if readOnly && !isDir {
		attrs |= winAttrReadonly
	}
	return winfspnative.FileInfo{
		FileAttributes: attrs,
		AllocationSize: alloc,
		FileSize:       sz,
		CreationTime:   uint64(fd.CreationTime.HighDateTime)<<32 | uint64(fd.CreationTime.LowDateTime),
		LastAccessTime: uint64(fd.LastAccessTime.HighDateTime)<<32 | uint64(fd.LastAccessTime.LowDateTime),
		LastWriteTime:  uint64(fd.LastWriteTime.HighDateTime)<<32 | uint64(fd.LastWriteTime.LowDateTime),
		ChangeTime:     uint64(fd.LastWriteTime.HighDateTime)<<32 | uint64(fd.LastWriteTime.LowDateTime),
	}
}

func (u *smbUncBackend) GetDirInfoByName(ctx interface{}, fileName string) (winfspnative.DirEntry, winfspnative.NTSTATUS) {
	nh := ctx.(*smbUncHandle)
	if u.isOffline() {
		return winfspnative.DirEntry{}, winfspnative.StatusNetworkUnreachable
	}
	if nh.isVRoot {
		se, ok := u.byAliasLow[strings.ToLower(fileName)]
		if !ok {
			return winfspnative.DirEntry{}, winfspnative.StatusObjectNameNotFound
		}
		return winfspnative.DirEntry{
			Name: se.alias,
			Info: synthWinFileInfo(true, 0, time.Now(), u.readOnly),
		}, winfspnative.StatusSuccess
	}
	if strings.ContainsAny(fileName, `\/:`+"\x00") || fileName == ".." {
		return winfspnative.DirEntry{}, winfspnative.StatusObjectNameInvalid
	}
	pat, err := windows.UTF16PtrFromString(strings.TrimRight(nh.extPath, `\`) + `\` + fileName)
	if err != nil {
		return winfspnative.DirEntry{}, winfspnative.StatusObjectNameInvalid
	}
	var fd windows.Win32finddata
	h, err := findFirstFileFastSMB(pat, &fd)
	if err != nil {
		u.tripOfflineProbeOnErr(err)
		return winfspnative.DirEntry{}, mapWin32ToNTSTATUS(err)
	}
	_ = windows.FindClose(h)
	return winfspnative.DirEntry{
		Name: windows.UTF16ToString(fd.FileName[:]),
		Info: findDataToFileInfo(&fd, u.readOnly),
	}, winfspnative.StatusSuccess
}

func (u *smbUncBackend) ReadDirectory(ctx interface{}, pattern, marker string, addFn func(name string, fi winfspnative.FileInfo) bool) winfspnative.NTSTATUS {
	nh := ctx.(*smbUncHandle)
	if nh.isVRoot {
		now := time.Now()
		skip := marker != ""
		for _, se := range u.shares {
			if skip {
				if strings.EqualFold(se.alias, marker) {
					skip = false
				}
				continue
			}
			if !addFn(se.alias, synthWinFileInfo(true, 0, now, u.readOnly)) {
				return winfspnative.StatusSuccess
			}
		}
		return winfspnative.StatusSuccess
	}
	if u.isOffline() {
		return winfspnative.StatusNetworkUnreachable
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

	// Fast path: handle-based 64KB FileIdBothDirectoryInfo streaming
	if procGetFileInfoByHandleSMB.Find() == nil && nh.h != 0 && nh.h != windows.InvalidHandle {
		nh.enumMu.Lock()
		defer nh.enumMu.Unlock()

		buf := make([]byte, 64*1024)
		restart := true
		for {
			wasFirst := restart
			class := uintptr(smbFileIdBothDirInfoClass)
			if restart {
				class = uintptr(smbFileIdBothDirRestartInfoClass)
				restart = false
			}
			r1, _, e1 := procGetFileInfoByHandleSMB.Call(uintptr(nh.h), class, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if r1 == 0 {
				if errors.Is(e1, windows.ERROR_NO_MORE_FILES) || errors.Is(e1, windows.ERROR_FILE_NOT_FOUND) {
					return winfspnative.StatusSuccess
				}
				if errors.Is(e1, windows.ERROR_NOT_SUPPORTED) || errors.Is(e1, errInvalidFunction) || (wasFirst && errors.Is(e1, windows.ERROR_ACCESS_DENIED)) {
					break // Fall back to FindFirstFileExW below
				}
				u.tripOfflineProbeOnErr(e1)
				return mapWin32ToNTSTATUS(e1)
			}
			off := 0
			for {
				if off+104 > len(buf) {
					break
				}
				nextOff := *(*uint32)(unsafe.Pointer(&buf[off+0]))
				ctime := *(*uint64)(unsafe.Pointer(&buf[off+8]))
				atime := *(*uint64)(unsafe.Pointer(&buf[off+16]))
				mtime := *(*uint64)(unsafe.Pointer(&buf[off+24]))
				chgTime := *(*uint64)(unsafe.Pointer(&buf[off+32]))
				endOfFile := *(*uint64)(unsafe.Pointer(&buf[off+40]))
				allocSize := *(*uint64)(unsafe.Pointer(&buf[off+48]))
				attrs := *(*uint32)(unsafe.Pointer(&buf[off+56]))
				nameLenBytes := *(*uint32)(unsafe.Pointer(&buf[off+60]))
				fileID := *(*uint64)(unsafe.Pointer(&buf[off+96]))
				nameOff := off + 104
				if nameOff+int(nameLenBytes) <= len(buf) && nameLenBytes >= 2 {
					name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[nameOff])), int(nameLenBytes/2)))
					if name == "." || name == ".." {
						if nh.isEntryRoot && u.singleShareRoot {
							// Root omits "." and ".."
						} else if shouldEmit(name) {
							fi := synthWinFileInfo(true, 0, time.Now(), u.readOnly)
							if !addFn(name, fi) {
								return winfspnative.StatusSuccess
							}
						}
					} else if shouldEmit(name) {
						isDir := (attrs & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
						sz, al := endOfFile, allocSize
						if isDir {
							sz, al = 0, 0
						} else if u.readOnly {
							attrs |= winAttrReadonly
						}
						fi := winfspnative.FileInfo{
							FileAttributes: attrs,
							AllocationSize: al,
							FileSize:       sz,
							CreationTime:   ctime,
							LastAccessTime: atime,
							LastWriteTime:  mtime,
							ChangeTime:     chgTime,
							IndexNumber:    fileID,
						}
						if !addFn(name, fi) {
							return winfspnative.StatusSuccess
						}
					}
				}
				if nextOff == 0 {
					break
				}
				off += int(nextOff)
			}
		}
	}

	// Fallback path: FindFirstFileExW (FindExInfoBasic + LARGE_FETCH)
	patStr := "*"
	if pattern != "" && !strings.ContainsAny(pattern, `\/:`+"\x00") && pattern != ".." {
		patStr = pattern
	}
	pat, err := windows.UTF16PtrFromString(strings.TrimRight(nh.extPath, `\`) + `\` + patStr)
	if err != nil {
		return winfspnative.StatusObjectNameInvalid
	}
	var fd windows.Win32finddata
	fh, err := findFirstFileFastSMB(pat, &fd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return winfspnative.StatusSuccess
		}
		u.tripOfflineProbeOnErr(err)
		return mapWin32ToNTSTATUS(err)
	}
	defer windows.FindClose(fh)
	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if shouldEmit(name) {
			if !addFn(name, findDataToFileInfo(&fd, u.readOnly)) {
				return winfspnative.StatusSuccess
			}
		}
		if err := windows.FindNextFile(fh, &fd); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return winfspnative.StatusSuccess
			}
			u.tripOfflineProbeOnErr(err)
			return mapWin32ToNTSTATUS(err)
		}
	}
}
