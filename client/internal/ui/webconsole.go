//go:build windows

package ui

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"context"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"landrive/client/internal/applog"
	"landrive/client/internal/config"
	"landrive/client/internal/upload"
	"landrive/client/internal/vfs"
	"landrive/shared/protocol"
	"landrive/shared/updater"
)

//go:embed web/*
var embeddedClientWeb embed.FS

// WebConsole serves the embedded AirLiveDrive-style SPA and local JSON/WS API over 127.0.0.1.
type WebConsole struct {
	cfg      *config.ClientConfig
	mgr      *vfs.DriveManager
	uploader *upload.Manager
	upd      *updater.Manager
	token    string
	baseURL  string
	ln       net.Listener
	srv      *http.Server

	wsMu      sync.RWMutex
	wsClients map[*wsSub]struct{}
	upgrader  websocket.Upgrader

	stopCh      chan struct{}
	closeOnce   sync.Once
	unsubLog    func()
	exitMu      sync.RWMutex
	exitHandler func()

	serviceMode bool
	tofuMu      sync.Mutex
	tofuWaiters map[string]chan bool
}

func (wc *WebConsole) SetServiceMode(enabled bool) {
	wc.serviceMode = enabled
}

func (wc *WebConsole) Addr() string {
	if wc.ln == nil {
		return ""
	}
	return wc.ln.Addr().String()
}

func (wc *WebConsole) Token() string {
	return wc.token
}

func (wc *WebConsole) SetExitHandler(fn func()) {
	wc.exitMu.Lock()
	wc.exitHandler = fn
	wc.exitMu.Unlock()
}

func (wc *WebConsole) triggerExit() {
	wc.exitMu.RLock()
	fn := wc.exitHandler
	wc.exitMu.RUnlock()
	if fn != nil {
		fn()
	}
}

type wsSub struct {
	conn *websocket.Conn
	send chan []byte
	once sync.Once
}

func (c *wsSub) close() {
	c.once.Do(func() {
		close(c.send)
		_ = c.conn.Close()
	})
}

func NewWebConsole(cfg *config.ClientConfig, mgr *vfs.DriveManager, uploader *upload.Manager, upd *updater.Manager) (*WebConsole, error) {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	wc := &WebConsole{
		cfg:       cfg,
		mgr:       mgr,
		uploader:  uploader,
		upd:       upd,
		token:     token,
		baseURL:   fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), token),
		ln:        ln,
		wsClients:   make(map[*wsSub]struct{}),
		tofuWaiters: make(map[string]chan bool),
		stopCh:      make(chan struct{}),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 8192,
			CheckOrigin: func(r *http.Request) bool {
				if !strings.HasPrefix(r.RemoteAddr, "127.0.0.1:") && !strings.HasPrefix(r.RemoteAddr, "[::1]:") {
					return false
				}
				origin := strings.TrimSpace(r.Header.Get("Origin"))
				if origin == "" {
					return true
				}
				low := strings.ToLower(origin)
				return strings.HasPrefix(low, "http://127.0.0.1:") ||
					strings.HasPrefix(low, "http://localhost:") ||
					strings.HasPrefix(low, "http://[::1]:")
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", wc.auth(wc.handleHealth))
	mux.HandleFunc("/api/bootstrap", wc.auth(wc.handleBootstrap))
	mux.HandleFunc("/api/drives", wc.auth(wc.handleDrives))
	mux.HandleFunc("/api/drives/connect", wc.auth(wc.handleDriveConnect))
	mux.HandleFunc("/api/drives/disconnect", wc.auth(wc.handleDriveDisconnect))
	mux.HandleFunc("/api/drives/connect-all", wc.auth(wc.handleDriveConnectAll))
	mux.HandleFunc("/api/drives/disconnect-all", wc.auth(wc.handleDriveDisconnectAll))
	mux.HandleFunc("/api/drives/letter", wc.auth(wc.handleDriveLetter))
	mux.HandleFunc("/api/drives/rename", wc.auth(wc.handleDriveRename))
	mux.HandleFunc("/api/drives/move", wc.auth(wc.handleDriveMove))
	mux.HandleFunc("/api/drives/open", wc.auth(wc.handleDriveOpen))
	mux.HandleFunc("/api/drives/available-letters", wc.auth(wc.handleAvailableLetters))
	mux.HandleFunc("/api/smb/probe", wc.auth(wc.handleSMBProbe))
	mux.HandleFunc("/api/smb/list-dirs", wc.auth(wc.handleSMBListDirs))
	mux.HandleFunc("/api/locks", wc.auth(wc.handleLocks))
	mux.HandleFunc("/api/locks/unlock", wc.auth(wc.handleForceUnlock))
	mux.HandleFunc("/api/uploads", wc.auth(wc.handleUploads))
	mux.HandleFunc("/api/uploads/cancel", wc.auth(wc.handleUploadCancel))
	mux.HandleFunc("/api/uploads/retry", wc.auth(wc.handleUploadRetry))
	mux.HandleFunc("/api/uploads/clear", wc.auth(wc.handleUploadClear))
	mux.HandleFunc("/api/logs", wc.auth(wc.handleLogs))
	mux.HandleFunc("/api/logs/export", wc.auth(wc.handleLogsExport))
	mux.HandleFunc("/api/logs/clear", wc.auth(wc.handleLogsClear))
	mux.HandleFunc("/api/options", wc.auth(wc.handleOptions))
	mux.HandleFunc("/api/cache/clear", wc.auth(wc.handleCacheClear))
	mux.HandleFunc("/api/winfsp/repair", wc.auth(wc.handleWinFspRepair))
	mux.HandleFunc("/api/app/restart-mode", wc.auth(wc.handleRestartMode))
	mux.HandleFunc("/api/tofu/respond", wc.auth(wc.handleTOFURespond))
	mux.HandleFunc("/api/system/migrate-legacy", wc.auth(wc.handleMigrateLegacy))
	mux.HandleFunc("/api/system/shutdown", wc.auth(wc.handleSystemShutdown))
	mux.HandleFunc("/api/update", wc.auth(wc.handleUpdate))
	mux.HandleFunc("/api/update/check", wc.auth(wc.handleUpdateCheck))
	mux.HandleFunc("/api/update/download", wc.auth(wc.handleUpdateDownload))
	mux.HandleFunc("/api/update/install", wc.auth(wc.handleUpdateInstall))
	mux.HandleFunc("/api/update/open-dir", wc.auth(wc.handleUpdateOpenDir))
	mux.HandleFunc("/ws/events", wc.auth(wc.handleWSEvents))

	sub, err := fs.Sub(embeddedClientWeb, "web")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(sub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		if r.URL.Path == "/" && r.URL.Query().Get("token") == wc.token {
			http.SetCookie(w, &http.Cookie{
				Name:     "ld_ui_token",
				Value:    wc.token,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
		}
		fileSrv.ServeHTTP(w, r)
	}))

	wc.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	wc.unsubLog = applog.Default.Subscribe(func(e applog.Entry) {
		wc.broadcast("log", e)
	})

	go func() {
		_ = wc.srv.Serve(ln)
	}()

	// Periodic disk space refresh every 20 seconds for connected drives.
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-wc.stopCh:
				return
			case <-ticker.C:
				wc.mgr.RefreshAllSpaces()
			}
		}
	}()

	return wc, nil
}

func (wc *WebConsole) URL() string {
	return wc.baseURL
}

func (wc *WebConsole) Close() {
	wc.closeOnce.Do(func() {
		if wc.unsubLog != nil {
			wc.unsubLog()
		}
		if wc.stopCh != nil {
			close(wc.stopCh)
		}
		wc.wsMu.Lock()
		for c := range wc.wsClients {
			delete(wc.wsClients, c)
			c.close()
		}
		wc.wsMu.Unlock()
		if wc.srv != nil {
			_ = wc.srv.Close()
		}
	})
}

func (wc *WebConsole) BroadcastDrives() {
	wc.broadcast("drives", wc.mgr.ListViews())
}

func (wc *WebConsole) BroadcastUploads() {
	wc.broadcast("uploads", wc.uploader.List())
}

func (wc *WebConsole) BroadcastUpdate(st updater.Status) {
	wc.broadcast("update", st)
}

func (wc *WebConsole) BroadcastBalloon(title, body string) {
	wc.broadcast("balloon", map[string]string{
		"title": title,
		"body":  body,
	})
}

func (wc *WebConsole) BroadcastDesktopOpen(targetPath string) {
	wc.broadcast("desktop_open", map[string]string{
		"path": targetPath,
	})
}

func (wc *WebConsole) BroadcastOptionsChanged(autoStart, minTray bool) {
	wc.broadcast("options", map[string]interface{}{
		"auto_start":       autoStart,
		"minimize_to_tray": minTray,
	})
}

func (wc *WebConsole) BroadcastTOFUMismatch(serverAddr, expectedPretty, actualPretty string) {
	wc.broadcast("tofu_mismatch", map[string]string{
		"server_addr":     serverAddr,
		"expected_pretty": expectedPretty,
		"actual_pretty":   actualPretty,
	})
}

// RequestTOFUFromDesktop delegates TOFU fingerprint confirmation to the connected desktop tray companion
// when running headless in Windows Session 0 (SYSTEM service mode).
func (wc *WebConsole) RequestTOFUFromDesktop(serverAddr, prettyFP, _ string) bool {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	reqID := hex.EncodeToString(raw[:])
	ch := make(chan bool, 1)

	wc.tofuMu.Lock()
	wc.tofuWaiters[reqID] = ch
	wc.tofuMu.Unlock()
	defer func() {
		wc.tofuMu.Lock()
		delete(wc.tofuWaiters, reqID)
		wc.tofuMu.Unlock()
	}()

	wc.broadcast("tofu_prompt", map[string]string{
		"id":                 reqID,
		"server_addr":        serverAddr,
		"fingerprint_pretty": prettyFP,
	})

	select {
	case ok := <-ch:
		return ok
	case <-wc.stopCh:
		return false
	case <-time.After(60 * time.Second):
		return false
	}
}

func (wc *WebConsole) openDesktopTarget(targetPath string) {
	if wc.serviceMode {
		wc.BroadcastDesktopOpen(targetPath)
		return
	}
	OpenShellTarget(targetPath)
}

func (wc *WebConsole) autoStartModeLabel() string {
	if wc.serviceMode {
		return "service"
	}
	return config.GetAutoStartMode()
}

func (wc *WebConsole) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"version":      updater.CurrentVersion,
		"service_mode": wc.serviceMode,
		"pid":          os.Getpid(),
	})
}

func (wc *WebConsole) handleDriveConnectAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	go wc.mgr.ConnectAll()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleDriveDisconnectAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	go wc.mgr.DisconnectAll()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleTOFURespond(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID       string `json:"id"`
		Accepted bool   `json:"accepted"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid body"})
		return
	}
	wc.tofuMu.Lock()
	ch, ok := wc.tofuWaiters[body.ID]
	wc.tofuMu.Unlock()
	if ok {
		select {
		case ch <- body.Accepted:
		default:
		}
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleSystemShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if !wc.serviceMode {
		writeJSONResp(w, http.StatusForbidden, map[string]interface{}{"error": "shutdown endpoint only available in service daemon mode"})
		return
	}
	applog.Info("SYSTEM", "", "收到系统服务停止指令，正在安全卸载全部虚拟磁盘并退出...")
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
	go func() {
		time.Sleep(80 * time.Millisecond)
		wc.triggerExit()
	}()
}

func (wc *WebConsole) handleMigrateLegacy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var payload config.MigrationPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid migration payload"})
		return
	}
	n, err := wc.cfg.ImportMigrationPayload(&payload)
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	if n > 0 {
		wc.mgr.UpdateDiskCacheMB(payload.DiskCacheMB)
		if wc.upd != nil {
			wc.upd.SetSettings(payload.UpdateMode, payload.UpdateRepo, "", false, true)
		}
		applog.Info("SYSTEM", "", "已自动从旧版用户配置迁移 %d 个磁盘至系统服务配置（机器级 DPAPI 加密）", n)
		wc.BroadcastDrives()
		go wc.mgr.ConnectAutoMounts()
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "imported": n})
}

func (wc *WebConsole) broadcast(eventType string, data interface{}) {
	raw, err := json.Marshal(map[string]interface{}{
		"type": eventType,
		"data": data,
	})
	if err != nil {
		return
	}
	wc.wsMu.RLock()
	targets := make([]*wsSub, 0, len(wc.wsClients))
	for c := range wc.wsClients {
		targets = append(targets, c)
	}
	wc.wsMu.RUnlock()
	for _, c := range targets {
		select {
		case c.send <- raw:
		default:
		}
	}
}

func (wc *WebConsole) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-LD-Token")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if tok == "" {
			if c, err := r.Cookie("ld_ui_token"); err == nil {
				tok = c.Value
			}
		}
		if tok != wc.token {
			writeJSONResp(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (wc *WebConsole) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	autoStart, minTray, fiTimeout, raKB, cacheMB, diskMB, mountNet, asyncUp, watchdogOn := wc.cfg.GetOptions()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"version":           updater.CurrentVersion,
		"drives":            wc.mgr.ListViews(),
		"update":            wc.getUpdateStatus(),
		"available_letters": vfs.ListAvailableDrives(""),
		"winfsp":            vfs.EnsureWinFspEnv(),
		"uploads":           wc.uploader.List(),
		"cache_stats":       wc.mgr.GetTotalCacheStats(),
		"disk_cache_stats":  wc.mgr.GetDiskCacheStats(),
		"options": map[string]interface{}{
			"auto_start":             autoStart,
			"minimize_to_tray":       minTray,
			"file_info_timeout_ms":   fiTimeout,
			"read_ahead_kb":          raKB,
			"cache_size_mb":          cacheMB,
			"disk_cache_mb":          diskMB,
			"mount_as_network_drive": mountNet,
			"async_upload_enabled":   asyncUp,
			"auto_remount_watchdog":  watchdogOn,
			"auto_start_mode":        wc.autoStartModeLabel(),
		},
	})
}

func (wc *WebConsole) handleDrives(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]interface{}{
			"drives":            wc.mgr.ListViews(),
			"available_letters": vfs.ListAvailableDrives(""),
		})

	case http.MethodPost:
		var body struct {
			Drive           config.DriveConfig `json:"drive"`
			Password        string             `json:"password"`
			ClearPassword   bool               `json:"clear_password"`
			Passphrase      string             `json:"passphrase"`
			ClearPassphrase bool               `json:"clear_passphrase"`
			ConnectNow      bool               `json:"connect_now"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "配置参数格式无效"})
			return
		}
		// If editing an already mounted drive, disconnect first so changes take effect cleanly.
		if body.Drive.ID != "" && body.ConnectNow {
			wc.mgr.Disconnect(body.Drive.ID)
		}
		saved, err := wc.cfg.UpsertDrive(body.Drive, body.Password, body.ClearPassword, body.Passphrase, body.ClearPassphrase)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		applog.Info("CONFIG", saved.ID, "已保存磁盘配置「%s」(%s -> %s)", saved.Name, strings.ToUpper(saved.Protocol), saved.DriveLetter)
		wc.BroadcastDrives()
		if body.ConnectNow {
			if err := wc.mgr.Connect(saved.ID); err != nil {
				writeJSONResp(w, http.StatusOK, map[string]interface{}{
					"ok":            true,
					"drive":         saved,
					"connect_error": err.Error(),
					"drives":        wc.mgr.ListViews(),
				})
				return
			}
		}
		writeJSONResp(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"drive":  saved,
			"drives": wc.mgr.ListViews(),
		})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "missing id"})
			return
		}
		wc.mgr.Disconnect(id)
		if err := wc.cfg.DeleteDrive(id); err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		applog.Info("CONFIG", id, "已删除磁盘配置")
		wc.BroadcastDrives()
		writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})

	default:
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (wc *WebConsole) handleDriveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "missing id"})
		return
	}
	if err := wc.mgr.Connect(body.ID); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error(), "drives": wc.mgr.ListViews()})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})
}

func (wc *WebConsole) handleDriveDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "missing id"})
		return
	}
	wc.mgr.Disconnect(body.ID)
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})
}

func (wc *WebConsole) handleDriveLetter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID          string `json:"id"`
		DriveLetter string `json:"drive_letter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid body"})
		return
	}
	wasConnected := false
	for _, v := range wc.mgr.ListViews() {
		if v.ID == body.ID && v.Connected {
			wasConnected = true
			break
		}
	}
	if wasConnected {
		wc.mgr.Disconnect(body.ID)
	}
	if err := wc.cfg.SetDriveLetter(body.ID, body.DriveLetter); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	if wasConnected {
		if err := wc.mgr.Connect(body.ID); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error(), "drives": wc.mgr.ListViews()})
			return
		}
	}
	wc.BroadcastDrives()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})
}

func (wc *WebConsole) handleDriveRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" || strings.TrimSpace(body.Name) == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "磁盘名称不能为空"})
		return
	}
	newName := strings.TrimSpace(body.Name)
	wasConnected := false
	for _, v := range wc.mgr.ListViews() {
		if v.ID == body.ID && v.Connected {
			wasConnected = true
			break
		}
	}
	if wasConnected {
		wc.mgr.Disconnect(body.ID)
	}
	if err := wc.cfg.SetDriveName(body.ID, newName); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	if wasConnected {
		if err := wc.mgr.Connect(body.ID); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error(), "drives": wc.mgr.ListViews()})
			return
		}
	}
	applog.Info("CONFIG", body.ID, "已将磁盘重命名为「%s」", newName)
	wc.BroadcastDrives()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})
}

func (wc *WebConsole) handleDriveMove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID    string `json:"id"`
		Delta int    `json:"delta"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid body"})
		return
	}
	_ = wc.cfg.MoveDrive(body.ID, body.Delta)
	wc.BroadcastDrives()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "drives": wc.mgr.ListViews()})
}

func (wc *WebConsole) handleDriveOpen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		DriveLetter string `json:"drive_letter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.DriveLetter == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "missing drive_letter"})
		return
	}
	d := config.NormalizeDriveLetter(body.DriveLetter)
	wc.openDesktopTarget(d + `\`)
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleAvailableLetters(w http.ResponseWriter, r *http.Request) {
	cur := r.URL.Query().Get("current")
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"letters": vfs.ListAvailableDrives(cur),
	})
}

func (wc *WebConsole) handleSMBProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		DriveID  string `json:"drive_id"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Domain   string `json:"domain"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
		return
	}
	pwd := body.Password
	if pwd == "" && body.DriveID != "" {
		if existing, ok := wc.cfg.GetDrive(body.DriveID); ok {
			pwd = existing.GetPassword()
		}
	}
	shares, err := vfs.ProbeSMBShares(body.Host, body.Port, body.Domain, body.Username, pwd)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	applog.Info("SMB", body.DriveID, "成功探测到 %s 上的 %d 个共享目录", body.Host, len(shares))
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"shares": shares})
}

func (wc *WebConsole) handleSMBListDirs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		DriveID   string `json:"drive_id"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		Domain    string `json:"domain"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		ShareName string `json:"share_name"`
		SubPath   string `json:"sub_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
		return
	}
	pwd := body.Password
	if pwd == "" && body.DriveID != "" {
		if existing, ok := wc.cfg.GetDrive(body.DriveID); ok {
			pwd = existing.GetPassword()
		}
	}
	dirs, err := vfs.ListSMBSubdirs(body.Host, body.Port, body.Domain, body.Username, pwd, body.ShareName, body.SubPath)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"dirs": dirs})
}

func (wc *WebConsole) handleLocks(w http.ResponseWriter, r *http.Request) {
	driveID := r.URL.Query().Get("drive_id")
	relPath := r.URL.Query().Get("rel_path")
	recent := ListRecentConflicts()
	if driveID == "" {
		writeJSONResp(w, http.StatusOK, map[string]interface{}{
			"handles":          []protocol.LockHandleInfo{},
			"network_locks":    []protocol.LockHandleInfo{},
			"host_locks":       []protocol.HostLockInfo{},
			"recent_conflicts": recent,
		})
		return
	}
	resp, err := wc.mgr.ListLanDriveLocks(driveID, relPath)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{
			"error":            err.Error(),
			"recent_conflicts": recent,
		})
		return
	}
	if resp.Code != protocol.ErrOK {
		writeJSONResp(w, http.StatusForbidden, map[string]interface{}{
			"error":            resp.Message,
			"code":             resp.Code,
			"recent_conflicts": recent,
		})
		return
	}
	handles := resp.Handles
	if handles == nil {
		handles = []protocol.LockHandleInfo{}
	}
	hostLocks := resp.HostLocks
	if hostLocks == nil {
		hostLocks = []protocol.HostLockInfo{}
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"code":             resp.Code,
		"handles":          handles,
		"network_locks":    handles,
		"host_locks":       hostLocks,
		"recent_conflicts": recent,
	})
}

func (wc *WebConsole) handleForceUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		DriveID  string `json:"drive_id"`
		HandleID uint64 `json:"handle_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.DriveID == "" || body.HandleID == 0 {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "参数不完整"})
		return
	}
	resp, err := wc.mgr.ForceUnlockLanDrive(body.DriveID, body.HandleID)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	if resp.Code != protocol.ErrOK {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": resp.Message})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "message": resp.Message})
}

func (wc *WebConsole) handleUploads(w http.ResponseWriter, r *http.Request) {
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"tasks": wc.uploader.List()})
}

func (wc *WebConsole) handleUploadCancel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	wc.uploader.Cancel(body.ID)
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "tasks": wc.uploader.List()})
}

func (wc *WebConsole) handleUploadRetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "missing id"})
		return
	}
	if err := wc.uploader.Retry(body.ID); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error(), "tasks": wc.uploader.List()})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "tasks": wc.uploader.List()})
}

func (wc *WebConsole) handleUploadClear(w http.ResponseWriter, r *http.Request) {
	wc.uploader.ClearCompleted()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "tasks": wc.uploader.List()})
}

func (wc *WebConsole) handleLogs(w http.ResponseWriter, r *http.Request) {
	lvl := r.URL.Query().Get("level")
	drv := r.URL.Query().Get("drive_id")
	q := r.URL.Query().Get("q")
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"logs": applog.Default.List(lvl, drv, q),
	})
}

func (wc *WebConsole) handleLogsExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="landrive-client-%s.log"`, time.Now().Format("20060102-150405")))
	_, _ = w.Write([]byte(applog.Default.ExportText()))
}

func (wc *WebConsole) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	applog.Default.Clear()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleOptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		autoStart, minTray, fiTimeout, raKB, cacheMB, diskMB, mountNet, asyncUp, watchdogOn := wc.cfg.GetOptions()
		writeJSONResp(w, http.StatusOK, map[string]interface{}{
			"auto_start":             autoStart,
			"minimize_to_tray":       minTray,
			"file_info_timeout_ms":   fiTimeout,
			"read_ahead_kb":          raKB,
			"cache_size_mb":          cacheMB,
			"disk_cache_mb":          diskMB,
			"mount_as_network_drive": mountNet,
			"async_upload_enabled":   asyncUp,
			"auto_remount_watchdog":  watchdogOn,
			"auto_start_mode":        wc.autoStartModeLabel(),
			"cache_stats":            wc.mgr.GetTotalCacheStats(),
			"disk_cache_stats":       wc.mgr.GetDiskCacheStats(),
			"winfsp":                 vfs.EnsureWinFspEnv(),
		})
	case http.MethodPost:
		var body struct {
			AutoStart           bool  `json:"auto_start"`
			MinimizeToTray      bool  `json:"minimize_to_tray"`
			FileInfoTimeoutMs   int   `json:"file_info_timeout_ms"`
			ReadAheadKB         int   `json:"read_ahead_kb"`
			CacheSizeMB         int   `json:"cache_size_mb"`
			DiskCacheMB         int   `json:"disk_cache_mb"`
			MountAsNetworkDrive bool  `json:"mount_as_network_drive"`
			AsyncUploadEnabled  bool  `json:"async_upload_enabled"`
			AutoRemountWatchdog *bool `json:"auto_remount_watchdog"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		watchdogOn := true
		if body.AutoRemountWatchdog != nil {
			watchdogOn = *body.AutoRemountWatchdog
		}
		if err := wc.cfg.UpdateOptions(body.AutoStart, body.MinimizeToTray, body.FileInfoTimeoutMs, body.ReadAheadKB, body.CacheSizeMB, body.DiskCacheMB, body.MountAsNetworkDrive, body.AsyncUploadEnabled, watchdogOn); err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		wc.mgr.UpdateDiskCacheMB(body.DiskCacheMB)
		wc.BroadcastDrives()
		wc.BroadcastOptionsChanged(body.AutoStart, body.MinimizeToTray)
		modeStr := "网络磁盘"
		if !body.MountAsNetworkDrive {
			modeStr = "本地磁盘"
		}
		applog.Info("OPTIONS", "", "全局选项已保存（默认挂载模式=%s，断网挂载守护=%v，异步后台上传=%v，元数据缓存=%dms，内存读缓存=%dMB，本地SSD缓存=%dMB）",
			modeStr, watchdogOn, body.AsyncUploadEnabled, body.FileInfoTimeoutMs, body.CacheSizeMB, body.DiskCacheMB)
		writeJSONResp(w, http.StatusOK, map[string]interface{}{
			"ok":               true,
			"disk_cache_stats": wc.mgr.GetDiskCacheStats(),
			"auto_start_mode":  wc.autoStartModeLabel(),
		})
	default:
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (wc *WebConsole) handleCacheClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	wc.mgr.ClearAllCaches()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"cache_stats":      wc.mgr.GetTotalCacheStats(),
		"disk_cache_stats": wc.mgr.GetDiskCacheStats(),
	})
}

func (wc *WebConsole) getUpdateStatus() updater.Status {
	if wc.upd == nil {
		return updater.Status{Mode: updater.ModeOff, CurrentVersion: updater.CurrentVersion, State: updater.StateIdle}
	}
	return wc.upd.Status()
}

func (wc *WebConsole) handleUpdate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]interface{}{"update": wc.getUpdateStatus()})
	case http.MethodPost:
		var body struct {
			Mode       string `json:"mode"`
			Repo       string `json:"repo"`
			Token      string `json:"token"`
			ClearToken bool   `json:"clear_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		if err := wc.cfg.SetUpdateConfig(body.Mode, body.Repo, "", true); err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		if wc.upd != nil {
			wc.upd.SetSettings(body.Mode, body.Repo, "", false, true)
		}
		applog.Info("UPDATE", "", "已保存自动更新策略：模式=%s，仓库=%s", updater.NormalizeMode(body.Mode), updater.NormalizeRepo(body.Repo))
		writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "update": wc.getUpdateStatus()})
	default:
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (wc *WebConsole) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if wc.upd == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "更新模块未初始化"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	st, err := wc.upd.CheckNow(ctx)
	if err != nil {
		writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": false, "error": err.Error(), "update": st})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "update": st})
}

func (wc *WebConsole) handleUpdateDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if wc.upd == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "更新模块未初始化"})
		return
	}
	go func() {
		_ = wc.upd.DownloadUpdate()
	}()
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "update": wc.getUpdateStatus()})
}

func (wc *WebConsole) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if wc.upd == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "更新模块未初始化"})
		return
	}
	p, err := wc.upd.VerifiedInstallerPath()
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	applog.Info("UPDATE", "", "正在启动已验证的客户端更新安装程序：%s", p)
	wc.openDesktopTarget(p)
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "path": p})
}

func (wc *WebConsole) handleUpdateOpenDir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if wc.upd == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "更新模块未初始化"})
		return
	}
	st := wc.upd.Status()
	if st.DownloadPath == "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "尚未下载更新包"})
		return
	}
	wc.openDesktopTarget(filepath.Dir(st.DownloadPath))
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (wc *WebConsole) handleRestartMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		Elevated bool `json:"elevated"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
		return
	}
	curElev := vfs.IsProcessElevated()
	if body.Elevated == curElev {
		writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "already": true, "is_elevated": curElev})
		return
	}
	waitArg := fmt.Sprintf("--wait-exit-pid=%d", os.Getpid())
	autoStart, _, _, _, _, _, _, _, _ := wc.cfg.GetOptions()
	if body.Elevated {
		if err := wc.cfg.SetPreferElevated(true); err != nil {
			applog.Warn("SYSTEM", "", "保存管理员偏好失败: %v", err)
		}
		if err := vfs.LaunchElevatedSelf("--no-deelevate", waitArg); err != nil {
			_ = wc.cfg.SetPreferElevated(false)
			writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		applog.Info("SYSTEM", "", "正在切换至管理员权限会话以启用本地磁盘 Mount Manager 全局挂载（将自动配置开机免 UAC 自启）...")
	} else {
		_ = wc.cfg.SetPreferElevated(false)
		// Delete elevated Scheduled Task while we still hold Admin privileges, and restore HKCU\Run if auto_start is enabled.
		_ = config.SyncAutoStartForStandardMode(autoStart)
		if !vfs.TryRelaunchNonElevated(waitArg) {
			writeJSONResp(w, http.StatusInternalServerError, map[string]interface{}{"error": "无法获取标准桌面用户令牌，请手动退出后以普通用户身份启动"})
			return
		}
		applog.Info("SYSTEM", "", "正在切换回标准桌面用户权限会话...")
	}
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "restarting": true, "target_elevated": body.Elevated})
	go func() {
		time.Sleep(180 * time.Millisecond)
		wc.triggerExit()
	}()
}

func (wc *WebConsole) handleWinFspRepair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	st, err := vfs.RepairWinFspService()
	if err != nil {
		applog.Error("WINFSP", "", "WinFsp 驱动检测修复失败: %v", err)
		writeJSONResp(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error(), "winfsp": st})
		return
	}
	applog.Info("WINFSP", "", "WinFsp 驱动检查完成：%s", st.DiagnosticMsg)
	writeJSONResp(w, http.StatusOK, map[string]interface{}{"ok": true, "winfsp": st})
}

func (wc *WebConsole) handleWSEvents(w http.ResponseWriter, r *http.Request) {
	conn, err := wc.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	sub := &wsSub{conn: conn, send: make(chan []byte, 128)}
	wc.wsMu.Lock()
	wc.wsClients[sub] = struct{}{}
	wc.wsMu.Unlock()

	go func() {
		defer func() {
			wc.wsMu.Lock()
			delete(wc.wsClients, sub)
			wc.wsMu.Unlock()
			sub.close()
		}()
		for msg := range sub.send {
			_ = sub.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := sub.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}()

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			wc.wsMu.Lock()
			delete(wc.wsClients, sub)
			wc.wsMu.Unlock()
			sub.close()
			return
		}
	}
}

func writeJSONResp(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
