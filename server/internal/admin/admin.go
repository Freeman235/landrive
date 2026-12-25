//go:build windows

package admin

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"strings"
	"sync"
	"time"

	"landrive/server/internal/acl"
	"landrive/server/internal/cert"
	"landrive/server/internal/config"
	"landrive/server/internal/db"
	"landrive/server/internal/handle"
	"landrive/server/internal/notify"
	"landrive/server/internal/winfs"
	"landrive/shared/updater"
)

//go:embed ui/*
var embeddedUI embed.FS

type adminSession struct {
	UserID    int64
	Username  string
	ExpiresAt time.Time
}

type loginFailWindow struct {
	count   int
	resetAt time.Time
}

const (
	webLoginFailWindow = 1 * time.Minute
	webLoginMaxFails   = 15
)

// Server provides the embedded Web management console and JSON REST APIs (SPEC section 8).
type Server struct {
	cfg         *config.Config
	certBundle  *cert.Bundle
	store       *db.Store
	aclCache    *acl.Cache
	handleTable *handle.Table
	notifyHub   *notify.Hub
	upd         *updater.Manager

	httpSrv     *http.Server
	setupMu     sync.Mutex
	sessMu      sync.RWMutex
	sessions    map[string]adminSession
	loginLimMu  sync.Mutex
	loginFails  map[string]*loginFailWindow
}

func NewServer(cfg *config.Config, bundle *cert.Bundle, store *db.Store, aclCache *acl.Cache, ht *handle.Table, hub *notify.Hub) *Server {
	dataDir := cfg.DataDir
	if !filepath.IsAbs(dataDir) && cfg.Path != "" {
		dataDir = filepath.Join(filepath.Dir(cfg.Path), dataDir)
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	uMode, uSource, uOfflineDir, uInterval := cfg.GetUpdateConfig()
	upd := updater.NewManager(updater.Options{
		CurrentVersion: updater.CurrentVersion,
		AssetName:      "LanDrive-Server-Setup.exe",
		DownloadDir:    filepath.Join(dataDir, "updates"),
		Mode:           uMode,
		Source:         uSource,
		OfflineDir:     uOfflineDir,
		Interval:       uInterval,
		Repo:           updater.DefaultRepo,
		OnLog: func(level, msg string) {
			log.Printf("[%s][UPDATE] %s", level, msg)
		},
	})
	return &Server{
		cfg:         cfg,
		certBundle:  bundle,
		store:       store,
		aclCache:    aclCache,
		handleTable: ht,
		notifyHub:   hub,
		upd:         upd,
		sessions:    make(map[string]adminSession),
		loginFails:  make(map[string]*loginFailWindow),
	}
}

func (s *Server) Start() error {
	mux := http.NewServeMux()

	// Auth & Bootstrap
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/setup", s.handleSetup)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// Protected Admin APIs
	mux.HandleFunc("/api/dashboard", s.requireAdmin(s.handleDashboard))
	mux.HandleFunc("/api/users", s.requireAdmin(s.handleUsers))
	mux.HandleFunc("/api/shares", s.requireAdmin(s.handleShares))
	mux.HandleFunc("/api/shares/acl", s.requireAdmin(s.handleShareACL))
	mux.HandleFunc("/api/permissions", s.requireAdmin(s.handlePermissions))
	mux.HandleFunc("/api/handles", s.requireAdmin(s.handleHandles))
	mux.HandleFunc("/api/handles/unlock", s.requireAdmin(s.handleForceUnlock))
	mux.HandleFunc("/api/host-locks", s.requireAdmin(s.handleHostLocks))
	mux.HandleFunc("/api/audit-logs", s.requireAdmin(s.handleAuditLogs))
	mux.HandleFunc("/api/update", s.requireAdmin(s.handleUpdate))
	mux.HandleFunc("/api/update/check", s.requireAdmin(s.handleUpdateCheck))
	mux.HandleFunc("/api/update/download", s.requireAdmin(s.handleUpdateDownload))
	mux.HandleFunc("/api/update/install", s.requireAdmin(s.handleUpdateInstall))
	mux.HandleFunc("/api/update/download-file", s.requireAdmin(s.handleUpdateDownloadFile))
	mux.HandleFunc("/ws/notifications", s.handleWSNotifications)

	uiSub, err := fs.Sub(embeddedUI, "ui")
	if err != nil {
		return err
	}
	fileSrv := http.FileServer(http.FS(uiSub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		fileSrv.ServeHTTP(w, r)
	}))

	s.httpSrv = &http.Server{
		Addr:              s.cfg.AdminListen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	var ln net.Listener
	var listenErr error
	for attempt := 1; attempt <= 12; attempt++ {
		ln, listenErr = net.Listen("tcp", s.cfg.AdminListen)
		if listenErr == nil {
			break
		}
		log.Printf("[WARN] Web Admin bind %s failed (%d/12): %v", s.cfg.AdminListen, attempt, listenErr)
		time.Sleep(500 * time.Millisecond)
	}
	if listenErr != nil {
		return listenErr
	}

	if s.upd != nil {
		s.upd.Start()
	}

	serveLn := ln
	if s.cfg.AdminTLS {
		tlsCfg := s.certBundle.ServerTLSConfig()
		s.httpSrv.TLSConfig = tlsCfg
		serveLn = tls.NewListener(ln, tlsCfg)
		log.Printf("[INFO] LanDrive Web Admin listening on https://%s", s.cfg.AdminListen)
	} else {
		log.Printf("[INFO] LanDrive Web Admin listening on http://%s", s.cfg.AdminListen)
	}

	go func() {
		serveErr := s.httpSrv.Serve(serveLn)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[ERROR] Web Admin stopped: %v", serveErr)
		}
	}()
	return nil
}

func (s *Server) Stop(ctx context.Context) {
	if s.upd != nil {
		s.upd.Stop()
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
		_ = s.httpSrv.Close()
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
			return
		}
		ctx := context.WithValue(r.Context(), adminUserKey{}, sess)
		next(w, r.WithContext(ctx))
	}
}

type adminUserKey struct{}

func (s *Server) currentSession(r *http.Request) (adminSession, bool) {
	c, err := r.Cookie("landrive_admin_sid")
	if err != nil || c.Value == "" {
		return adminSession{}, false
	}
	now := time.Now()
	s.sessMu.RLock()
	sess, ok := s.sessions[c.Value]
	s.sessMu.RUnlock()
	if !ok {
		return adminSession{}, false
	}
	if now.After(sess.ExpiresAt) {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
		return adminSession{}, false
	}
	// Verify live admin role & enabled status so demoted/disabled admins lose Web access immediately.
	if !s.aclCache.IsEnabledAdmin(sess.UserID) {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
		return adminSession{}, false
	}
	return sess, true
}

func (s *Server) invalidateUserWebSessions(userID int64) {
	s.sessMu.Lock()
	for tok, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, tok)
		}
	}
	s.sessMu.Unlock()
}

func (s *Server) createSessionCookie(w http.ResponseWriter, userID int64, username string) {
	var raw [24]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])
	now := time.Now()
	exp := now.Add(12 * time.Hour)

	s.sessMu.Lock()
	// Sweep expired sessions to prevent unbounded memory growth.
	for tok, sess := range s.sessions {
		if now.After(sess.ExpiresAt) {
			delete(s.sessions, tok)
		}
	}
	s.sessions[token] = adminSession{
		UserID:    userID,
		Username:  username,
		ExpiresAt: exp,
	}
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "landrive_admin_sid",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.AdminTLS,
		SameSite: http.SameSiteStrictMode,
		Expires:  exp,
	})
}

func (s *Server) isLoginRateLimited(remoteAddr string) bool {
	ip := adminRemoteIP(remoteAddr)
	now := time.Now()
	s.loginLimMu.Lock()
	defer s.loginLimMu.Unlock()
	if fw, ok := s.loginFails[ip]; ok {
		if now.Before(fw.resetAt) {
			return fw.count >= webLoginMaxFails
		}
		delete(s.loginFails, ip)
	}
	return false
}

func (s *Server) recordLoginFailure(remoteAddr string) {
	ip := adminRemoteIP(remoteAddr)
	now := time.Now()
	s.loginLimMu.Lock()
	defer s.loginLimMu.Unlock()
	if len(s.loginFails) > 512 {
		for k, v := range s.loginFails {
			if !now.Before(v.resetAt) {
				delete(s.loginFails, k)
			}
		}
	}
	fw, ok := s.loginFails[ip]
	if !ok || !now.Before(fw.resetAt) {
		s.loginFails[ip] = &loginFailWindow{count: 1, resetAt: now.Add(webLoginFailWindow)}
		return
	}
	fw.count++
}

func (s *Server) clearLoginFailures(remoteAddr string) {
	ip := adminRemoteIP(remoteAddr)
	s.loginLimMu.Lock()
	delete(s.loginFails, ip)
	s.loginLimMu.Unlock()
}

func adminRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	hasAdmin, err := s.store.HasAnyAdmin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	sess, authed := s.currentSession(r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"needs_setup":   !hasAdmin,
		"authenticated": authed,
		"username":      sess.Username,
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	hasAdmin, err := s.store.HasAnyAdmin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	if hasAdmin {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "initial admin already exists"})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid request body"})
		return
	}
	if len(strings.TrimSpace(body.Password)) < 6 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "密码长度至少需要 6 位"})
		return
	}
	u, err := s.store.CreateUser(r.Context(), body.Username, body.Password, "admin", true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	_ = s.aclCache.Reload(r.Context())
	s.createSessionCookie(w, u.ID, u.Username)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "username": u.Username})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if s.isLoginRateLimited(r.RemoteAddr) {
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{"error": "登录失败次数过多，请 1 分钟后重试"})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
		return
	}
	u, ok := s.aclCache.AuthenticateAdmin(body.Username, body.Password)
	if !ok {
		s.recordLoginFailure(r.RemoteAddr)
		s.store.EnqueueAudit(db.AuditEvent{
			Username:   body.Username,
			ClientIP:   r.RemoteAddr,
			Action:     "LOGIN",
			TargetPath: "web_admin",
			Detail:     map[string]interface{}{"success": false},
		})
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "管理员账号或密码错误"})
		return
	}
	s.clearLoginFailures(r.RemoteAddr)

	uid := u.ID
	s.store.EnqueueAudit(db.AuditEvent{
		UserID:     &uid,
		Username:   u.Username,
		ClientIP:   r.RemoteAddr,
		Action:     "LOGIN",
		TargetPath: "web_admin",
		Detail:     map[string]interface{}{"success": true},
	})
	s.createSessionCookie(w, u.ID, u.Username)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "username": u.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("landrive_admin_sid"); err == nil && c.Value != "" {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "landrive_admin_sid",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	shares, err := s.store.ListShares(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	type shareDisk struct {
		ID         int64  `json:"id"`
		Name       string `json:"name"`
		HostPath   string `json:"host_path"`
		QuotaBytes int64  `json:"quota_bytes"`
		TotalBytes uint64 `json:"total_bytes"`
		FreeBytes  uint64 `json:"free_bytes"`
		UsedBytes  uint64 `json:"used_bytes"`
		PathExists bool   `json:"path_exists"`
	}

	disks := make([]shareDisk, 0, len(shares))
	for _, sh := range shares {
		st, statErr := os.Stat(sh.HostPath)
		exists := statErr == nil && st.IsDir()
		var total, free, used uint64
		if exists {
			t, f, _, code := winfs.StatFS(sh.HostPath, sh.QuotaBytes)
			if code == 0 {
				total = t
				free = f
				if total > free {
					used = total - free
				}
			}
		}
		disks = append(disks, shareDisk{
			ID:         sh.ID,
			Name:       sh.Name,
			HostPath:   sh.HostPath,
			QuotaBytes: sh.QuotaBytes,
			TotalBytes: total,
			FreeBytes:  free,
			UsedBytes:  used,
			PathExists: exists,
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"online_clients":     s.handleTable.OnlineSessionCount(),
		"active_handles":     s.handleTable.ActiveHandleCount(),
		"rpc_listen":         s.cfg.RPCListen,
		"fingerprint_pretty": s.certBundle.FingerprintPretty,
		"fingerprint_hex":    s.certBundle.FingerprintHex,
		"cert_not_after":     s.certBundle.NotAfter.Format("2006-01-02"),
		"version":            updater.CurrentVersion,
		"update":             s.getUpdateStatus(),
		"shares_disk":        disks,
	})
}

func (s *Server) getUpdateStatus() updater.Status {
	if s.upd == nil {
		return updater.Status{Mode: updater.ModeOff, CurrentVersion: updater.CurrentVersion, State: updater.StateIdle}
	}
	return s.upd.Status()
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{"update": s.getUpdateStatus()})
	case http.MethodPost:
		var body struct {
			Mode       string `json:"mode"`
			Source     string `json:"source"`
			OfflineDir string `json:"offline_dir"`
			Interval   string `json:"interval"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		normSource := updater.NormalizeSource(body.Source)
		normInterval := updater.NormalizeInterval(body.Interval)
		cleanDir := strings.TrimSpace(body.OfflineDir)
		if normSource == updater.SourceOffline && cleanDir == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "离线更新模式下请填写离线安装包所在目录"})
			return
		}
		if err := s.cfg.SetUpdateConfig(body.Mode, normSource, cleanDir, normInterval); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		if s.upd != nil {
			s.upd.SetSettings(body.Mode, normSource, cleanDir, normInterval)
		}
		log.Printf("[INFO][UPDATE] admin updated settings: mode=%s interval=%s source=%s offline_dir=%s", updater.NormalizeMode(body.Mode), normInterval, normSource, cleanDir)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "update": s.getUpdateStatus()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if s.upd == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "updater unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	st, err := s.upd.CheckNow(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false, "error": err.Error(), "update": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "update": st})
}

func (s *Server) handleUpdateDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if s.upd == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "updater unavailable"})
		return
	}
	go func() {
		_ = s.upd.DownloadUpdate()
	}()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "update": s.getUpdateStatus()})
}

func (s *Server) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if s.upd == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "updater unavailable"})
		return
	}
	p, err := s.upd.VerifiedInstallerPath()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	dataDir := s.cfg.DataDir
	if !filepath.IsAbs(dataDir) && s.cfg.Path != "" {
		dataDir = filepath.Join(filepath.Dir(s.cfg.Path), dataDir)
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	_ = os.MkdirAll(dataDir, 0755)
	setupLog := filepath.Join(dataDir, "setup-upgrade.log")
	const detachedProcess = 0x00000008
	cmd := exec.Command(p, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS", "/FORCECLOSEAPPLICATIONS", "/LOG="+setupLog)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | detachedProcess,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": "启动服务端静默升级程序失败: " + err.Error()})
		return
	}
	log.Printf("[INFO][UPDATE] started silent server upgrade installer (PID=%d): %s", cmd.Process.Pid, p)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "pid": cmd.Process.Pid, "path": p})
}

func (s *Server) handleUpdateDownloadFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	if s.upd == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "updater unavailable"})
		return
	}
	p, err := s.upd.VerifiedInstallerPath()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(p)+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, p)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		users, err := s.store.ListUsers(ctx)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"users": users})

	case http.MethodPost:
		var body struct {
			Username  string `json:"username"`
			Password  string `json:"password"`
			Role      string `json:"role"`
			IsEnabled bool   `json:"is_enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		u, err := s.store.CreateUser(ctx, body.Username, body.Password, body.Role, body.IsEnabled)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
		writeJSON(w, http.StatusOK, map[string]interface{}{"user": u})

	case http.MethodPut:
		var body struct {
			ID          int64  `json:"id"`
			Role        string `json:"role"`
			IsEnabled   bool   `json:"is_enabled"`
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		if err := s.store.UpdateUser(ctx, body.ID, body.Role, body.IsEnabled, body.NewPassword); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
		if !body.IsEnabled || body.NewPassword != "" || body.Role != "admin" {
			s.invalidateUserWebSessions(body.ID)
		}
		if !body.IsEnabled || body.NewPassword != "" {
			s.handleTable.KickUserSessions(body.ID)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		sess := ctx.Value(adminUserKey{}).(adminSession)
		if id == sess.UserID {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "不能删除当前登录的管理员账号"})
			return
		}
		if err := s.store.DeleteUser(ctx, id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
		s.invalidateUserWebSessions(id)
		s.handleTable.KickUserSessions(id)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (s *Server) handleShares(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		shares, err := s.store.ListShares(ctx)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"shares": shares})

	case http.MethodPost:
		var body struct {
			Name       string `json:"name"`
			HostPath   string `json:"host_path"`
			QuotaBytes int64  `json:"quota_bytes"`
			AutoCreate bool   `json:"auto_create"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		if body.AutoCreate {
			_ = os.MkdirAll(body.HostPath, 0755)
		}
		if st, err := os.Stat(body.HostPath); err != nil || !st.IsDir() {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "宿主机目录不存在或不是有效文件夹，请检查路径或勾选自动创建"})
			return
		}
		sh, err := s.store.CreateShare(ctx, body.Name, body.HostPath, body.QuotaBytes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
		writeJSON(w, http.StatusOK, map[string]interface{}{"share": sh})

	case http.MethodPut:
		var body struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			HostPath   string `json:"host_path"`
			QuotaBytes int64  `json:"quota_bytes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		if st, err := os.Stat(strings.TrimSpace(body.HostPath)); err != nil || !st.IsDir() {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "宿主机目录不存在或不是有效文件夹，请检查路径"})
			return
		}
		if err := s.store.UpdateShare(ctx, body.ID, body.Name, body.HostPath, body.QuotaBytes); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		winfs.InvalidateRealRootCache("")
		_ = s.aclCache.Reload(ctx)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err := s.store.DeleteShare(ctx, id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		winfs.InvalidateRealRootCache("")
		_ = s.aclCache.Reload(ctx)
		s.handleTable.KickShareSessions(id)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (s *Server) handlePermissions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		perms, err := s.store.ListPermissions(ctx)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"permissions": perms})

	case http.MethodPost:
		var body struct {
			UserID      int64  `json:"user_id"`
			ShareID     int64  `json:"share_id"`
			AccessLevel string `json:"access_level"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		if err := s.store.SetPermission(ctx, body.UserID, body.ShareID, body.AccessLevel); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		// SPEC 2.2: write DB first, then synchronously refresh ACLCache.
		_ = s.aclCache.Reload(ctx)
		if body.AccessLevel == "deny" {
			s.handleTable.KickShareUserSessions(body.UserID, body.ShareID)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

// handleShareACL exposes manual NTFS permission isolation inspection, lock, and restore in the Web Admin UI.
// Never auto-applied; always explicitly triggered by an administrator with confirmation.
func (s *Server) handleShareACL(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	shares, err := s.store.ListShares(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	findShare := func(id int64) (db.Share, bool) {
		for _, sh := range shares {
			if sh.ID == id {
				return sh, true
			}
		}
		return db.Share{}, false
	}

	switch r.Method {
	case http.MethodGet:
		if customPath := strings.TrimSpace(r.URL.Query().Get("path")); customPath != "" {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status": winfs.InspectShareACL(customPath),
			})
			return
		}
		idStr := r.URL.Query().Get("share_id")
		if idStr != "" {
			id, _ := strconv.ParseInt(idStr, 10, 64)
			sh, ok := findShare(id)
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "共享目录不存在"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"share_id": sh.ID,
				"status":   winfs.InspectShareACL(sh.HostPath),
			})
			return
		}
		statuses := make(map[int64]winfs.ShareACLStatus, len(shares))
		var stMu sync.Mutex
		var wg sync.WaitGroup
		for _, sh := range shares {
			wg.Add(1)
			go func(share db.Share) {
				defer wg.Done()
				st := winfs.InspectShareACL(share.HostPath)
				stMu.Lock()
				statuses[share.ID] = st
				stMu.Unlock()
			}(sh)
		}
		wg.Wait()
		writeJSON(w, http.StatusOK, map[string]interface{}{"statuses": statuses})

	case http.MethodPost:
		var body struct {
			ShareID int64  `json:"share_id"`
			Path    string `json:"path"`
			Action  string `json:"action"` // "strict" | "admin_only" | "host_readonly" | "restore" | "lock"
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
			return
		}
		targetPath := strings.TrimSpace(body.Path)
		targetLabel := targetPath
		if body.ShareID > 0 {
			sh, ok := findShare(body.ShareID)
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "共享目录不存在"})
				return
			}
			targetPath = sh.HostPath
			targetLabel = sh.Name + ":" + sh.HostPath
		}
		if targetPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "请选择共享目录或填写宿主机文件夹路径"})
			return
		}

		sess := ctx.Value(adminUserKey{}).(adminSession)
		uid := sess.UserID

		output, opErr := winfs.ApplyShareACLMode(targetPath, body.Action)
		if opErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": opErr.Error(), "output": output})
			return
		}

		s.store.EnqueueAudit(db.AuditEvent{
			UserID:     &uid,
			Username:   sess.Username,
			ClientIP:   r.RemoteAddr,
			Action:     "NTFS_ACL_" + strings.ToUpper(strings.TrimSpace(body.Action)),
			TargetPath: targetLabel,
			Detail: map[string]interface{}{
				"share_id": body.ShareID,
				"path":     targetPath,
				"action":   body.Action,
			},
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"output": output,
			"status": winfs.InspectShareACL(targetPath),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
	}
}

func (s *Server) handleHandles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	list := s.handleTable.List(q)
	if list == nil {
		list = []handle.EntryView{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"handles": list})
}

func (s *Server) handleForceUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		HandleID uint64 `json:"handle_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid json"})
		return
	}
	evicted, ok := s.handleTable.ForceUnlock(body.HandleID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "该句柄已关闭或不存在"})
		return
	}

	sess := r.Context().Value(adminUserKey{}).(adminSession)
	uid := sess.UserID
	s.store.EnqueueAudit(db.AuditEvent{
		UserID:     &uid,
		Username:   sess.Username,
		ClientIP:   r.RemoteAddr,
		Action:     "FORCE_UNLOCK",
		TargetPath: evicted.ShareName + ":" + evicted.RelPath,
		Detail: map[string]interface{}{
			"handle_id":       evicted.HandleID,
			"target_user":     evicted.Username,
			"target_ip":       evicted.ClientIP,
			"target_hostname": evicted.ClientHostname,
		},
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "evicted": evicted})
}

func (s *Server) handleHostLocks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "请输入要查询的宿主机文件完整路径"})
		return
	}
	procs, err := winfs.QueryLockingProcesses(body.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"processes": procs})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))

	filter := db.AuditFilter{
		Action:   strings.TrimSpace(q.Get("action")),
		Username: strings.TrimSpace(q.Get("username")),
		Page:     page,
		PageSize: pageSize,
	}
	if fromStr := q.Get("from"); fromStr != "" {
		if t, err := time.Parse(time.RFC3339, fromStr); err == nil {
			filter.From = &t
		}
	}
	if toStr := q.Get("to"); toStr != "" {
		if t, err := time.Parse(time.RFC3339, toStr); err == nil {
			filter.To = &t
		}
	}

	rows, total, err := s.store.QueryAuditLogs(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error()})
		return
	}
	if rows == nil {
		rows = []db.AuditLogRow{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logs":      rows,
		"total":     total,
		"page":      filter.Page,
		"page_size": filter.PageSize,
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleWSNotifications(w http.ResponseWriter, r *http.Request) {
	if s.notifyHub == nil {
		http.Error(w, "notifications disabled", http.StatusServiceUnavailable)
		return
	}
	if _, authed := s.currentSession(r); !authed && !notify.IsLoopbackAddr(r.RemoteAddr) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.notifyHub.ServeWS(w, r)
}
