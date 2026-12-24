//go:build windows

package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
	"landrive/shared/updater"
)

// ServiceRuntimeInfo describes the active local loopback endpoint exposed by the LanDrive-Client SYSTEM service.
type ServiceRuntimeInfo struct {
	PID         int    `json:"pid"`
	Addr        string `json:"addr"`
	Token       string `json:"token"`
	Version     string `json:"version"`
	ServiceMode bool   `json:"service_mode"`
}

func (r ServiceRuntimeInfo) BaseURL() string {
	return fmt.Sprintf("http://%s/?token=%s", r.Addr, r.Token)
}

func writeServiceRuntimeFile(info ServiceRuntimeInfo) error {
	p := config.ServiceRuntimePath()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	srcPtr, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	const movefileReplaceExisting = 0x1
	const movefileWriteThrough = 0x8
	if err := windows.MoveFileEx(srcPtr, dstPtr, movefileReplaceExisting|movefileWriteThrough); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Ensure standard desktop users on this PC can read runtime.json to attach the tray UI while client.yaml stays locked.
	grantFileReadForDesktopUsers(p)
	return nil
}

func removeServiceRuntimeFile() {
	_ = os.Remove(config.ServiceRuntimePath())
}

func icaclsExePath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "icacls.exe")
}

func grantFileReadForDesktopUsers(path string) {
	cmd := exec.Command(icaclsExePath(), path, "/grant:r", "*S-1-5-11:(R)") // Authenticated Users Read
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func lockDownServiceConfigACL(cfgPath string) {
	if _, err := os.Stat(cfgPath); err != nil {
		return
	}
	// Restrict client.yaml strictly to SYSTEM and Administrators so raw machine-DPAPI config is not world-readable.
	cmd := exec.Command(icaclsExePath(), cfgPath, "/inheritance:r", "/grant:r", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

// ReadServiceRuntime loads runtime.json written by the LanDrive-Client SYSTEM service.
func ReadServiceRuntime() (ServiceRuntimeInfo, error) {
	var info ServiceRuntimeInfo
	raw, err := os.ReadFile(config.ServiceRuntimePath())
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return info, err
	}
	if strings.TrimSpace(info.Addr) == "" || strings.TrimSpace(info.Token) == "" {
		return info, fmt.Errorf("incomplete service runtime descriptor")
	}
	return info, nil
}

// CheckServiceHealth verifies that the endpoint in runtime.json is genuinely alive and authenticated.
func CheckServiceHealth(info ServiceRuntimeInfo) bool {
	if info.Addr == "" || info.Token == "" {
		return false
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	req, err := http.NewRequest(http.MethodGet, "http://"+info.Addr+"/api/health", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-LD-Token", info.Token)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// WaitForServiceRuntime polls runtime.json + /api/health until the SYSTEM service is ready or timeout expires.
func WaitForServiceRuntime(timeout time.Duration) (ServiceRuntimeInfo, bool) {
	deadline := time.Now().Add(timeout)
	for {
		if info, err := ReadServiceRuntime(); err == nil && CheckServiceHealth(info) {
			return info, true
		}
		if time.Now().After(deadline) {
			return ServiceRuntimeInfo{}, false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

var (
	modAdvapi32Svc                         = windows.NewLazySystemDLL("advapi32.dll")
	procConvertStringSDToSDWSvc            = modAdvapi32Svc.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

const (
	svcLogMaxBytes   = 10 * 1024 * 1024 // 10 MB per log file
	svcLogMaxBackups = 3
)

// clientRotatingLogWriter bounds landrive-client-svc.log to maxBytes per file and keeps maxBackups rotated files.
type clientRotatingLogWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	f          *os.File
	curSize    int64
}

func newClientRotatingLogWriter(path string, maxBytes int64, maxBackups int) (*clientRotatingLogWriter, error) {
	w := &clientRotatingLogWriter{
		path:       path,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *clientRotatingLogWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	var sz int64
	if fi, err := f.Stat(); err == nil {
		sz = fi.Size()
	}
	w.f = f
	w.curSize = sz
	return nil
}

func (w *clientRotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.curSize+int64(len(p)) > w.maxBytes {
		_ = w.f.Close()
		w.f = nil
		for i := w.maxBackups; i >= 1; i-- {
			src := w.path
			if i > 1 {
				src = fmt.Sprintf("%s.%d", w.path, i-1)
			}
			dst := fmt.Sprintf("%s.%d", w.path, i)
			_ = os.Remove(dst)
			_ = os.Rename(src, dst)
		}
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.curSize += int64(n)
	return n, err
}

func (w *clientRotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
}

// createSystemOnlyStopEvent creates a manual-reset named kernel Event accessible ONLY to NT AUTHORITY\SYSTEM (S-1-5-18).
func createSystemOnlyStopEvent(name string) (windows.Handle, error) {
	sddlPtr, err := windows.UTF16PtrFromString("D:P(A;;GA;;;SY)")
	if err != nil {
		return 0, err
	}
	var sd uintptr
	const sddlRevision1 = 1
	r1, _, e1 := procConvertStringSDToSDWSvc.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 || sd == 0 {
		return 0, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %v", e1)
	}
	defer windows.LocalFree(windows.Handle(sd))

	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(sd)),
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.CreateEvent(&sa, 1, 0, namePtr)
}

func bindProcessToKillOnCloseJob(pid int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	procH, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	defer windows.CloseHandle(procH)
	if err := windows.AssignProcessToJobObject(job, procH); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

type clientServiceRuntime struct {
	cfg      *config.ClientConfig
	mgr      *vfs.DriveManager
	uploader *upload.Manager
	upd      *updater.Manager
	console  *WebConsole
	logFile  io.Closer
	stopOnce sync.Once
}

func startClientServiceRuntime(cfgPath string) (*clientServiceRuntime, error) {
	dataDir := config.ServiceDataDir()
	_ = os.Setenv("LANDRIVE_DATA_DIR", dataDir)
	_ = os.MkdirAll(dataDir, 0755)
	updatesDir := filepath.Join(dataDir, "Updates")
	_ = os.MkdirAll(updatesDir, 0755)

	logPath := filepath.Join(dataDir, "landrive-client-svc.log")
	var logFile io.Closer
	if rw, err := newClientRotatingLogWriter(logPath, svcLogMaxBytes, svcLogMaxBackups); err == nil {
		logFile = rw
		log.SetOutput(io.MultiWriter(os.Stderr, rw))
	}

	if strings.TrimSpace(cfgPath) == "" {
		cfgPath = config.ServiceConfigPath()
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("load service config: %w", err)
	}
	cfg.UseMachineDPAPI = true
	lockDownServiceConfigACL(cfgPath)

	st := vfs.EnsureWinFspEnv()
	vfs.EnableLinkedConnections()

	mgr := vfs.NewDriveManager(cfg)
	uploader := upload.NewManager()
	mgr.SetUploadManager(uploader)

	updMode, updSource, updOfflineDir, updInterval := cfg.GetUpdateConfig()
	var lastNotifiedUpdateVer string
	var lastNotifiedDownloadedVer string
	var updNotifyMu sync.Mutex
	var console *WebConsole

	upd := updater.NewManager(updater.Options{
		CurrentVersion: updater.CurrentVersion,
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    updatesDir,
		Mode:           updMode,
		Source:         updSource,
		OfflineDir:     updOfflineDir,
		Interval:       updInterval,
		Repo:           updater.DefaultRepo,
		OnLog: func(level, msg string) {
			if level == "WARN" || level == "ERROR" {
				applog.Warn("UPDATE", "", "%s", msg)
			} else {
				applog.Info("UPDATE", "", "%s", msg)
			}
		},
		OnChange: func(ust updater.Status) {
			if console != nil {
				console.BroadcastUpdate(ust)
			}
			if !ust.HasUpdate || ust.LatestVersion == "" {
				return
			}
			updNotifyMu.Lock()
			defer updNotifyMu.Unlock()
			if ust.State == updater.StateDownloaded && ust.Verified && lastNotifiedDownloadedVer != ust.LatestVersion {
				lastNotifiedDownloadedVer = ust.LatestVersion
				lastNotifiedUpdateVer = ust.LatestVersion
				if ust.DownloadPath != "" {
					grantFileReadForDesktopUsers(ust.DownloadPath)
				}
				if console != nil {
					console.BroadcastBalloon("LanDrive 新版本已就绪", fmt.Sprintf("v%s 安装包已拷贝/下载并通过 SHA-256 校验，请在「关于」中点击一键安装。", ust.LatestVersion))
				}
			} else if ust.State == updater.StateAvailable && ust.Mode == updater.ModeCheck && lastNotifiedUpdateVer != ust.LatestVersion {
				lastNotifiedUpdateVer = ust.LatestVersion
				srcLabel := "GitHub"
				if ust.Source == updater.SourceOffline {
					srcLabel = "离线更新目录"
				}
				if console != nil {
					console.BroadcastBalloon("发现 LanDrive 新版本", fmt.Sprintf("%s 检测到 v%s（当前 v%s），可打开客户端「关于」获取更新。", srcLabel, ust.LatestVersion, ust.CurrentVersion))
				}
			}
		},
	})

	console, err = NewWebConsole(cfg, mgr, uploader, upd)
	if err != nil {
		mgr.Close()
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("init webconsole: %w", err)
	}
	console.SetServiceMode(true)

	mgr.OnTOFU = console.RequestTOFUFromDesktop
	mgr.OnFPMismatch = console.BroadcastTOFUMismatch
	mgr.OnLockConflict = func(driveName, currentUser string, ev protocol.LockConflictNotifyPush) {
		holder := ev.HolderUser + " (" + ev.HolderHost + ")"
		if ev.ConflictType == "LOCAL_HOST" {
			holder = fmt.Sprintf("宿主机进程 %s (PID:%d)", ev.LocalProcessName, ev.LocalPID)
		}
		console.BroadcastBalloon("LanDrive 文件占用冲突", fmt.Sprintf("%s：%s 正被 %s 占用，请稍后重试或联系管理员解锁。", driveName, ev.RelPath, holder))
	}
	mgr.OnChanged = func() {
		console.BroadcastDrives()
		lockDownServiceConfigACL(cfgPath)
	}
	uploader.OnChange = func() {
		console.BroadcastUploads()
	}

	rtInfo := ServiceRuntimeInfo{
		PID:         os.Getpid(),
		Addr:        console.Addr(),
		Token:       console.Token(),
		Version:     updater.CurrentVersion,
		ServiceMode: true,
	}
	if err := writeServiceRuntimeFile(rtInfo); err != nil {
		applog.Warn("SYSTEM", "", "写入服务运行时描述文件失败: %v", err)
	}

	applog.Info("SYSTEM", "", "LanDrive 客户端后台服务 v%s 已启动（%s，IPC=%s）", updater.CurrentVersion, st.DiagnosticMsg, console.Addr())
	upd.Start()
	go mgr.ConnectAutoMounts()

	return &clientServiceRuntime{
		cfg:      cfg,
		mgr:      mgr,
		uploader: uploader,
		upd:      upd,
		console:  console,
		logFile:  logFile,
	}, nil
}

func (rt *clientServiceRuntime) stop() {
	rt.stopOnce.Do(func() {
		removeServiceRuntimeFile()
		if rt.upd != nil {
			rt.upd.Stop()
		}
		if rt.mgr != nil {
			rt.mgr.Close()
		}
		if rt.console != nil {
			rt.console.Close()
		}
		if rt.logFile != nil {
			_ = rt.logFile.Close()
		}
	})
}

// RunDaemonWorker runs the actual SYSTEM WinFsp mount daemon in a dedicated child process spawned by
// RunServiceSupervisor. Running in a child process that NEVER calls StartServiceCtrlDispatcherW avoids
// WinFsp-FUSE's FspServiceLoop conflict (Status=0xC000010E) while retaining the full NT AUTHORITY\SYSTEM
// token so Mount Manager (\\.\X:) local drives and \GLOBAL?? network drives stay globally visible.
func RunDaemonWorker(cfgPath, stopEventName string) error {
	rt, err := startClientServiceRuntime(cfgPath)
	if err != nil {
		return err
	}
	stopCh := make(chan struct{})
	var once sync.Once
	triggerStop := func() {
		once.Do(func() { close(stopCh) })
	}
	rt.console.SetExitHandler(triggerStop)

	if strings.TrimSpace(stopEventName) != "" {
		if ptr, pErr := windows.UTF16PtrFromString(stopEventName); pErr == nil {
			if h, oErr := windows.OpenEvent(windows.SYNCHRONIZE, false, ptr); oErr == nil && h != 0 {
				go func(ev windows.Handle) {
					defer windows.CloseHandle(ev)
					_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
					applog.Info("SYSTEM", "", "收到系统服务停止事件，正在安全卸载全部虚拟磁盘并退出...")
					triggerStop()
				}(h)
			}
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-stopCh:
	case <-sigCh:
	}
	rt.stop()
	return nil
}

type clientSupervisorService struct {
	cfgPath string
}

func (ws *clientSupervisorService) startChild() (*exec.Cmd, windows.Handle, windows.Handle, error) {
	exePath, err := os.Executable()
	if err != nil {
		return nil, 0, 0, err
	}
	eventName := fmt.Sprintf(`Global\LanDriveClientStop_%d_%s`, os.Getpid(), config.NewID())
	stopEvt, err := createSystemOnlyStopEvent(eventName)
	if err != nil {
		return nil, 0, 0, err
	}
	args := []string{"--daemon", "--stop-event", eventName}
	if strings.TrimSpace(ws.cfgPath) != "" {
		args = append(args, "-config", ws.cfgPath)
	}
	cmd := exec.Command(exePath, args...)
	cmd.Dir = filepath.Dir(exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(stopEvt)
		return nil, 0, 0, err
	}
	jobH, jobErr := bindProcessToKillOnCloseJob(cmd.Process.Pid)
	if jobErr != nil {
		log.Printf("[WARN] failed to bind --daemon to Job Object: %v", jobErr)
		jobH = 0
	}
	return cmd, stopEvt, jobH, nil
}

func stopDaemonGracefully(cmd *exec.Cmd, stopEvt, jobH windows.Handle, waitDone <-chan error) {
	if cmd != nil && cmd.Process != nil {
		if stopEvt != 0 {
			_ = windows.SetEvent(stopEvt)
		}
		select {
		case <-waitDone:
		case <-time.After(8 * time.Second):
			if jobH != 0 {
				_ = windows.TerminateJobObject(jobH, 1)
			} else {
				_ = cmd.Process.Kill()
			}
			select {
			case <-waitDone:
			case <-time.After(2 * time.Second):
			}
		}
	}
	if stopEvt != 0 {
		_ = windows.CloseHandle(stopEvt)
	}
	if jobH != 0 {
		_ = windows.CloseHandle(jobH)
	}
	removeServiceRuntimeFile()
}

func (ws *clientSupervisorService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	stopSupervisorCh := make(chan struct{})
	supervisorDoneCh := make(chan struct{})

	go func() {
		defer close(supervisorDoneCh)
		const (
			minBackoff     = 3 * time.Second
			maxBackoff     = 30 * time.Second
			healthyRuntime = 60 * time.Second
		)
		backoff := minBackoff
		nextBackoff := func() time.Duration {
			d := backoff
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			return d
		}
		for {
			startedAt := time.Now()
			cmd, stopEvt, jobH, err := ws.startChild()
			if err != nil {
				wait := nextBackoff()
				log.Printf("[WARN] failed to spawn --daemon worker (%v), retrying in %v", err, wait)
				select {
				case <-stopSupervisorCh:
					return
				case <-time.After(wait):
					continue
				}
			}
			waitDone := make(chan error, 1)
			go func(c *exec.Cmd) {
				waitDone <- c.Wait()
			}(cmd)

			select {
			case <-stopSupervisorCh:
				stopDaemonGracefully(cmd, stopEvt, jobH, waitDone)
				return
			case waitErr := <-waitDone:
				if stopEvt != 0 {
					_ = windows.CloseHandle(stopEvt)
				}
				if jobH != 0 {
					_ = windows.CloseHandle(jobH)
				}
				removeServiceRuntimeFile()
				if time.Since(startedAt) >= healthyRuntime {
					backoff = minBackoff
				}
				wait := nextBackoff()
				log.Printf("[WARN] --daemon worker exited unexpectedly (%v) after %v, respawning in %v", waitErr, time.Since(startedAt).Round(time.Second), wait)
				select {
				case <-stopSupervisorCh:
					return
				case <-time.After(wait):
				}
			}
		}
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			close(stopSupervisorCh)
			<-supervisorDoneCh
			return false, 0
		}
	}
	close(stopSupervisorCh)
	<-supervisorDoneCh
	return false, 0
}

// RunServiceSupervisor runs as the thin Windows SCM service host ("LanDrive-Client") under LocalSystem
// and supervises the child --daemon worker so WinFsp-FUSE never collides with StartServiceCtrlDispatcherW.
func RunServiceSupervisor(cfgPath string) error {
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		return svc.Run(vfs.ClientServiceName, &clientSupervisorService{cfgPath: cfgPath})
	}
	return RunDaemonWorker(cfgPath, "")
}

// ---------- Desktop Tray Companion (Normal Non-Elevated User Session) ----------

func svcPostJSON(rt ServiceRuntimeInfo, path string, payload interface{}) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+rt.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-LD-Token", rt.Token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func svcGetBootstrap(rt ServiceRuntimeInfo) (drives []vfs.DriveRuntimeView, autoStart bool, minTray bool, ok bool) {
	req, err := http.NewRequest(http.MethodGet, "http://"+rt.Addr+"/api/bootstrap", nil)
	if err != nil {
		return nil, true, true, false
	}
	req.Header.Set("X-LD-Token", rt.Token)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, true, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, true, true, false
	}
	var out struct {
		Drives  []vfs.DriveRuntimeView `json:"drives"`
		Options struct {
			AutoStart      bool `json:"auto_start"`
			MinimizeToTray bool `json:"minimize_to_tray"`
		} `json:"options"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, true, true, false
	}
	return out.Drives, out.Options.AutoStart, out.Options.MinimizeToTray, true
}

// tryMigrateLegacyUserConfig decrypts legacy %APPDATA%\LanDrive\client.yaml in the desktop user's session
// (the only session able to decrypt legacy user-DPAPI passwords) and migrates it once into the SYSTEM service.
func tryMigrateLegacyUserConfig(rt ServiceRuntimeInfo) {
	drives, _, _, ok := svcGetBootstrap(rt)
	if !ok || len(drives) > 0 {
		return
	}
	legacyPath := config.DefaultConfigPath()
	if _, err := os.Stat(legacyPath); err != nil {
		return
	}
	legacyCfg, err := config.Load(legacyPath)
	if err != nil || len(legacyCfg.ListDrives()) == 0 {
		return
	}
	payload := legacyCfg.ExportMigrationPayload()
	_ = svcPostJSON(rt, "/api/system/migrate-legacy", payload)
}

// RunTrayCompanion runs the lightweight standard-user desktop tray + WebView2 UI attached to the SYSTEM service.
func RunTrayCompanion(initialRT ServiceRuntimeInfo, startMinimized bool) {
	var (
		rtMu        sync.RWMutex
		curRT       = initialRT
		tipMu       sync.Mutex
		currentTip  = "LanDrive 服务已连接"
		trayHwnd    uintptr
		trayIconH   uintptr
		quitOnce    sync.Once
		stopWSCh    = make(chan struct{})
		minTrayFlag = true
		optsMu      sync.RWMutex
		labelCache  = make(map[string]string) // driveLetter -> "prefix|name"
		labelMu     sync.Mutex
	)

	getRT := func() ServiceRuntimeInfo {
		rtMu.RLock()
		r := curRT
		rtMu.RUnlock()
		return r
	}
	setRT := func(r ServiceRuntimeInfo) {
		rtMu.Lock()
		curRT = r
		rtMu.Unlock()
	}

	var migratedOnce sync.Once
	runMigrationIfReady := func(rt ServiceRuntimeInfo) {
		if rt.Addr == "" || rt.Token == "" {
			return
		}
		migratedOnce.Do(func() {
			tryMigrateLegacyUserConfig(rt)
		})
	}
	runMigrationIfReady(initialRT)

	applyHKCUFriendlyLabels := func(drives []vfs.DriveRuntimeView) {
		labelMu.Lock()
		defer labelMu.Unlock()
		seen := make(map[string]struct{}, len(drives))
		for _, d := range drives {
			if !d.Connected || d.EffectiveMountMode != "network" || strings.TrimSpace(d.VolumePrefix) == "" {
				continue
			}
			dl := config.NormalizeDriveLetter(d.DriveLetter)
			seen[dl] = struct{}{}
			key := d.VolumePrefix + "|" + d.Name
			if labelCache[dl] != key {
				vfs.SetNetworkDriveFriendlyLabel(d.VolumePrefix, d.Name)
				vfs.NotifyExplorerDriveAdded(dl)
				labelCache[dl] = key
			}
		}
		for dl := range labelCache {
			if _, ok := seen[dl]; !ok {
				delete(labelCache, dl)
			}
		}
	}

	updateTipFromCounts := func(conn, total, activeUp int) {
		tip := fmt.Sprintf("LanDrive (服务) - 已连接 %d / %d 个磁盘", conn, total)
		if activeUp > 0 {
			tip = fmt.Sprintf("%s · 上传中 %d 个", tip, activeUp)
		}
		tipMu.Lock()
		currentTip = tip
		hwnd := trayHwnd
		tipMu.Unlock()
		if hwnd != 0 {
			procPostMessageUI.Call(hwnd, wmTrayUpdateTip, 0, 0)
		}
	}

	initURL := ""
	if initialRT.Addr != "" && initialRT.Token != "" {
		initURL = initialRT.BaseURL()
	}
	if initialRT.Addr != "" {
		if initDrives, autoStart, minTray, ok := svcGetBootstrap(initialRT); ok {
			optsMu.Lock()
			minTrayFlag = minTray
			optsMu.Unlock()
			_ = config.SyncTrayAutoStart(autoStart)
			applyHKCUFriendlyLabels(initDrives)
			conn := 0
			for _, d := range initDrives {
				if d.Connected {
					conn++
				}
			}
			updateTipFromCounts(conn, len(initDrives), 0)
		}
	}

	win := NewAppWindow(initURL)

	// Persistent WS event subscriber to relay Session-0 balloons, desktop shell opens, TOFU dialogs, and HKCU drive labels.
	go func() {
		var lastDrives []vfs.DriveRuntimeView
		var lastActiveUp int
		for {
			select {
			case <-stopWSCh:
				return
			default:
			}
			rt := getRT()
			if !CheckServiceHealth(rt) {
				if fresh, err := ReadServiceRuntime(); err == nil && CheckServiceHealth(fresh) {
					setRT(fresh)
					win.SetURL(fresh.BaseURL())
					runMigrationIfReady(fresh)
					rt = fresh
				} else {
					select {
					case <-stopWSCh:
						return
					case <-time.After(1500 * time.Millisecond):
						continue
					}
				}
			}
			win.SetURL(rt.BaseURL())
			runMigrationIfReady(rt)
			wsURL := fmt.Sprintf("ws://%s/ws/events?token=%s", rt.Addr, rt.Token)
			conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err != nil {
				select {
				case <-stopWSCh:
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}

			// Re-sync drive labels & counts immediately upon (re)connect.
			if drvs, autoStart, minTray, ok := svcGetBootstrap(rt); ok {
				optsMu.Lock()
				minTrayFlag = minTray
				optsMu.Unlock()
				_ = config.SyncTrayAutoStart(autoStart)
				lastDrives = drvs
				applyHKCUFriendlyLabels(drvs)
				c := 0
				for _, d := range drvs {
					if d.Connected {
						c++
					}
				}
				updateTipFromCounts(c, len(drvs), lastActiveUp)
			}

			doneRead := make(chan struct{})
			go func() {
				select {
				case <-stopWSCh:
					_ = conn.Close()
				case <-doneRead:
				}
			}()

			for {
				_, raw, rErr := conn.ReadMessage()
				if rErr != nil {
					break
				}
				var env struct {
					Type string          `json:"type"`
					Data json.RawMessage `json:"data"`
				}
				if json.Unmarshal(raw, &env) != nil {
					continue
				}
				switch env.Type {
				case "drives":
					var drvs []vfs.DriveRuntimeView
					if json.Unmarshal(env.Data, &drvs) == nil {
						lastDrives = drvs
						applyHKCUFriendlyLabels(drvs)
						c := 0
						for _, d := range drvs {
							if d.Connected {
								c++
							}
						}
						updateTipFromCounts(c, len(drvs), lastActiveUp)
					}
				case "uploads":
					var tasks []upload.Task
					if json.Unmarshal(env.Data, &tasks) == nil {
						active := 0
						for _, t := range tasks {
							if t.Status == upload.StatusRunning || t.Status == upload.StatusQueued {
								active++
							}
						}
						lastActiveUp = active
						c := 0
						for _, d := range lastDrives {
							if d.Connected {
								c++
							}
						}
						updateTipFromCounts(c, len(lastDrives), lastActiveUp)
					}
				case "balloon":
					var b struct {
						Title string `json:"title"`
						Body  string `json:"body"`
					}
					if json.Unmarshal(env.Data, &b) == nil && b.Title != "" {
						ShowBalloonNotification(b.Title, b.Body)
					}
				case "desktop_open":
					var o struct {
						Path string `json:"path"`
					}
					if json.Unmarshal(env.Data, &o) == nil && o.Path != "" {
						OpenShellTarget(o.Path)
					}
				case "options":
					var o struct {
						AutoStart      bool `json:"auto_start"`
						MinimizeToTray bool `json:"minimize_to_tray"`
					}
					if json.Unmarshal(env.Data, &o) == nil {
						optsMu.Lock()
						minTrayFlag = o.MinimizeToTray
						optsMu.Unlock()
						_ = config.SyncTrayAutoStart(o.AutoStart)
					}
				case "tofu_prompt":
					var tp struct {
						ID                string `json:"id"`
						ServerAddr        string `json:"server_addr"`
						FingerprintPretty string `json:"fingerprint_pretty"`
					}
					if json.Unmarshal(env.Data, &tp) == nil && tp.ID != "" {
						go func(id, addr, fp string, targetRT ServiceRuntimeInfo) {
							ok := ConfirmTOFUFingerprint(addr, fp, "")
							_ = svcPostJSON(targetRT, "/api/tofu/respond", map[string]interface{}{
								"id":       id,
								"accepted": ok,
							})
						}(tp.ID, tp.ServerAddr, tp.FingerprintPretty, rt)
					}
				case "tofu_mismatch":
					var tm struct {
						ServerAddr     string `json:"server_addr"`
						ExpectedPretty string `json:"expected_pretty"`
						ActualPretty   string `json:"actual_pretty"`
					}
					if json.Unmarshal(env.Data, &tm) == nil && tm.ServerAddr != "" {
						go AlertFingerprintMismatch(tm.ServerAddr, tm.ExpectedPretty, tm.ActualPretty)
					}
				}
			}
			close(doneRead)
			_ = conn.Close()
			select {
			case <-stopWSCh:
				return
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	trayIconH = loadHIconFromICO(AppIconBytes(), 0)
	if trayIconH == 0 {
		trayIconH, _, _ = procLoadIconW.Call(0, 32512)
	}

	taskbarCreatedMsgPtr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	wmTaskbarCreatedR, _, _ := procRegisterWindowMsgWTray.Call(uintptr(unsafe.Pointer(taskbarCreatedMsgPtr)))
	wmTaskbarCreated := uint32(wmTaskbarCreatedR)

	addOrUpdateIcon := func(hwnd uintptr, action uintptr) {
		tipMu.Lock()
		tip := currentTip
		tipMu.Unlock()

		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = hwnd
		nid.uID = 1
		nid.uFlags = nifMessageTray | nifIcon | nifTip
		nid.uCallbackMessage = wmTrayCallback
		nid.hIcon = trayIconH
		copyUTF16(nid.szTip[:], tip)
		procShellNotifyIcon.Call(action, uintptr(unsafe.Pointer(&nid)))
	}

	removeIcon := func(hwnd uintptr) {
		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = hwnd
		nid.uID = 1
		procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}

	showContextMenu := func(hwnd uintptr) {
		menu, _, _ := procCreatePopupMenuTray.Call()
		if menu == 0 {
			return
		}
		defer procDestroyMenuTray.Call(menu)

		appendItem := func(flags uintptr, id uintptr, text string) {
			if text == "" {
				procAppendMenuWTray.Call(menu, flags, id, 0)
				return
			}
			ptr, _ := windows.UTF16PtrFromString(text)
			procAppendMenuWTray.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
		}

		appendItem(mfStringTray, cmdTrayOpen, "打开 LanDrive 控制台")
		appendItem(mfSeparatorTray, 0, "")
		appendItem(mfStringTray, cmdTrayConnectAll, "连接全部磁盘")
		appendItem(mfStringTray, cmdTrayDisconnectAll, "断开全部磁盘")
		appendItem(mfSeparatorTray, 0, "")
		appendItem(mfStringTray, cmdTrayOpenBrowser, "在浏览器中打开控制台")
		appendItem(mfStringTray, cmdTrayQuit, "退出托盘界面（后台服务保持运行）")

		var pt point
		procGetCursorPosTray.Call(uintptr(unsafe.Pointer(&pt)))
		procSetForegroundWinUI.Call(hwnd)
		procTrackPopupMenuTray.Call(menu, tpmBottomAlign|tpmRightAlign, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
		procPostMessageUI.Call(hwnd, 0, 0, 0)
	}

	shutdownTray := func(hwnd uintptr) {
		quitOnce.Do(func() {
			close(stopWSCh)
			CleanupBalloonIcon()
			CleanupWindowIcons()
			procPostMessageUI.Call(hwnd, wmTrayQuit, 0, 0)
		})
	}

	win.OnClosed = func() {
		optsMu.RLock()
		mt := minTrayFlag
		optsMu.RUnlock()
		if !mt {
			tipMu.Lock()
			h := trayHwnd
			tipMu.Unlock()
			if h != 0 {
				go shutdownTray(h)
			}
		}
	}

	className, _ := windows.UTF16PtrFromString(clientTrayClassName)
	wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
		if wmTaskbarCreated != 0 && msg == wmTaskbarCreated {
			addOrUpdateIcon(hwnd, nimAdd)
			return 0
		}
		switch msg {
		case wmTrayCallback:
			switch lParam & 0xFFFF {
			case wmLButtonDblClk:
				win.Show()
			case wmRButtonUpTray:
				showContextMenu(hwnd)
			}
			return 0
		case wmTrayActivate:
			win.Show()
			return 0
		case wmTrayBalloon:
			for _, item := range drainBalloonQueue() {
				var nid notifyIconDataW
				nid.cbSize = uint32(unsafe.Sizeof(nid))
				nid.hWnd = hwnd
				nid.uID = 1
				nid.uFlags = nifInfo | nifIcon
				nid.hIcon = trayIconH
				nid.uTimeout = 6000
				nid.dwInfoFlags = niifWarning
				copyUTF16(nid.szInfoTitle[:], item.title)
				copyUTF16(nid.szInfo[:], item.body)
				procShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
			}
			return 0
		case wmTrayUpdateTip:
			addOrUpdateIcon(hwnd, nimModify)
			return 0
		case wmTrayQuit:
			removeIcon(hwnd)
			procDestroyWindow.Call(hwnd)
			return 0
		case wmCommandTray:
			switch wParam & 0xFFFF {
			case cmdTrayOpen:
				win.Show()
			case cmdTrayConnectAll:
				go func(rt ServiceRuntimeInfo) { _ = svcPostJSON(rt, "/api/drives/connect-all", nil) }(getRT())
			case cmdTrayDisconnectAll:
				go func(rt ServiceRuntimeInfo) { _ = svcPostJSON(rt, "/api/drives/disconnect-all", nil) }(getRT())
			case cmdTrayOpenBrowser:
				if rt := getRT(); rt.Addr != "" && rt.Token != "" {
					OpenShellTarget(rt.BaseURL())
				} else {
					ShowInfoBox("LanDrive 后台服务正在启动", "请数秒后重试打开控制台。", false)
				}
			case cmdTrayQuit:
				go shutdownTray(hwnd)
			}
			return 0
		case wmDestroyTray:
			removeIcon(hwnd)
			procPostQuitMessageUI.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hIcon:         trayIconH,
		lpszClassName: className,
		hIconSm:       trayIconH,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	title, _ := windows.UTF16PtrFromString("LanDrive")
	hwnd, _, _ := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		ShowInfoBox("LanDrive 启动失败", "无法创建系统托盘窗口", true)
		return
	}

	tipMu.Lock()
	trayHwnd = hwnd
	tipMu.Unlock()
	registerPrimaryTrayForBalloon(hwnd, wmTrayBalloon)

	addOrUpdateIcon(hwnd, nimAdd)

	if !startMinimized {
		win.Show()
	}

	var m msgStruct
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	unregisterPrimaryTrayForBalloon()
	if trayIconH != 0 {
		procDestroyIconUI.Call(trayIconH)
	}
}
