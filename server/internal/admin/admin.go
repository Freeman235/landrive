//go:build windows

package admin

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strconv"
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
)

//go:embed ui/*
var embeddedUI embed.FS

type adminSession struct {
	UserID    int64
	Username  string
	ExpiresAt time.Time
}

// Server provides the embedded Web management console and JSON REST APIs (SPEC section 8).
type Server struct {
	cfg         *config.Config
	certBundle  *cert.Bundle
	store       *db.Store
	aclCache    *acl.Cache
	handleTable *handle.Table
	notifyHub   *notify.Hub

	httpSrv  *http.Server
	sessMu   sync.RWMutex
	sessions map[string]adminSession
}

func NewServer(cfg *config.Config, bundle *cert.Bundle, store *db.Store, aclCache *acl.Cache, ht *handle.Table, hub *notify.Hub) *Server {
	return &Server{
		cfg:         cfg,
		certBundle:  bundle,
		store:       store,
		aclCache:    aclCache,
		handleTable: ht,
		notifyHub:   hub,
		sessions:    make(map[string]adminSession),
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

	go func() {
		var serveErr error
		if s.cfg.AdminTLS {
			s.httpSrv.TLSConfig = s.certBundle.ServerTLSConfig()
			log.Printf("[INFO] LanDrive Web Admin listening on https://%s", s.cfg.AdminListen)
			serveErr = s.httpSrv.ListenAndServeTLS("", "")
		} else {
			log.Printf("[INFO] LanDrive Web Admin listening on http://%s", s.cfg.AdminListen)
			serveErr = s.httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[ERROR] Web Admin stopped: %v", serveErr)
		}
	}()
	return nil
}

func (s *Server) Stop(ctx context.Context) {
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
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
	s.sessMu.RLock()
	sess, ok := s.sessions[c.Value]
	s.sessMu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		return adminSession{}, false
	}
	return sess, true
}

func (s *Server) createSessionCookie(w http.ResponseWriter, userID int64, username string) {
	var raw [24]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])
	exp := time.Now().Add(12 * time.Hour)

	s.sessMu.Lock()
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
		"shares_disk":        disks,
	})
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
		if err := s.store.UpdateShare(ctx, body.ID, body.Name, body.HostPath, body.QuotaBytes); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err := s.store.DeleteShare(ctx, id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": err.Error()})
			return
		}
		_ = s.aclCache.Reload(ctx)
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
		for _, sh := range shares {
			statuses[sh.ID] = winfs.InspectShareACL(sh.HostPath)
		}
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
