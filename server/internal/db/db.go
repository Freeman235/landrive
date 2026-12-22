package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// SchemaDDL implements the exact 4-table PostgreSQL 16 schema in SPEC section 7.
const SchemaDDL = `
CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      VARCHAR(64) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          VARCHAR(16) NOT NULL DEFAULT 'user',
    is_enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS shares (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(128) UNIQUE NOT NULL,
    host_path   TEXT NOT NULL,
    quota_bytes BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS permissions (
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_id     BIGINT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    access_level VARCHAR(16) NOT NULL,
    PRIMARY KEY (user_id, share_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT,
    username    VARCHAR(64),
    client_ip   INET,
    action      VARCHAR(32) NOT NULL,
    target_path TEXT,
    detail      JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action_user ON audit_logs (action, username);
`

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	IsEnabled    bool      `json:"is_enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Share struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	HostPath   string    `json:"host_path"`
	QuotaBytes int64     `json:"quota_bytes"`
	CreatedAt  time.Time `json:"created_at"`
}

type Permission struct {
	UserID      int64  `json:"user_id"`
	ShareID     int64  `json:"share_id"`
	AccessLevel string `json:"access_level"`
}

type AuditEvent struct {
	UserID     *int64                 `json:"user_id"`
	Username   string                 `json:"username"`
	ClientIP   string                 `json:"client_ip"`
	Action     string                 `json:"action"`
	TargetPath string                 `json:"target_path"`
	Detail     map[string]interface{} `json:"detail"`
	CreatedAt  time.Time              `json:"created_at"`
}

type AuditLogRow struct {
	ID         int64           `json:"id"`
	UserID     *int64          `json:"user_id"`
	Username   string          `json:"username"`
	ClientIP   string          `json:"client_ip"`
	Action     string          `json:"action"`
	TargetPath string          `json:"target_path"`
	Detail     json.RawMessage `json:"detail"`
	CreatedAt  time.Time       `json:"created_at"`
}

type Store struct {
	Pool     *pgxpool.Pool
	auditMu  sync.RWMutex
	closed   bool
	auditCh  chan AuditEvent
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewStore connects to PostgreSQL 16 via pgxpool, executes DDL migrations, and starts async batch audit logging.
func NewStore(ctx context.Context, databaseURL string) (*Store, error) {
	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	poolCfg.MaxConns = 16
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if _, err := pool.Exec(ctx, SchemaDDL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}

	s := &Store{
		Pool:    pool,
		// SPEC 2.3: channel capacity 4096.
		auditCh: make(chan AuditEvent, 4096),
	}
	s.wg.Add(1)
	go s.auditWorker()
	return s, nil
}

// Close flushes pending audit logs and closes pgxpool safely without panicking concurrent writers.
func (s *Store) Close() {
	s.stopOnce.Do(func() {
		s.auditMu.Lock()
		s.closed = true
		close(s.auditCh)
		s.auditMu.Unlock()
		s.wg.Wait()
		s.Pool.Close()
	})
}

// EnqueueAudit non-blockingly submits an audit event to the async CopyFrom worker.
func (s *Store) EnqueueAudit(ev AuditEvent) {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now()
	}
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.auditCh <- ev:
	default:
		log.Printf("[WARN] audit channel full (4096), dropping event action=%s user=%s", ev.Action, ev.Username)
	}
}

// auditWorker flushes every 200 events or every 500ms via pgx.CopyFrom as required by SPEC section 2.3.
func (s *Store) auditWorker() {
	defer s.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	pruneTicker := time.NewTicker(24 * time.Hour)
	defer pruneTicker.Stop()

	pruneOldAuditLogs := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tag, err := s.Pool.Exec(ctx, `DELETE FROM audit_logs WHERE created_at < NOW() - INTERVAL '90 days'`)
		if err != nil {
			log.Printf("[WARN] audit_logs retention prune failed: %v", err)
		} else if tag.RowsAffected() > 0 {
			log.Printf("[INFO] pruned %d expired audit_logs (>90 days)", tag.RowsAffected())
		}
	}

	batch := make([]AuditEvent, 0, 200)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rows := make([][]interface{}, 0, len(batch))
		for _, item := range batch {
			var ipVal interface{}
			if cleanIP := stripPort(item.ClientIP); cleanIP != "" {
				if addr, err := netip.ParseAddr(cleanIP); err == nil {
					ipVal = addr
				}
			}
			var detailBytes []byte
			if item.Detail != nil {
				detailBytes, _ = json.Marshal(item.Detail)
			}
			rows = append(rows, []interface{}{
				item.UserID,
				item.Username,
				ipVal,
				item.Action,
				item.TargetPath,
				detailBytes,
				item.CreatedAt,
			})
		}

		_, err := s.Pool.CopyFrom(
			ctx,
			pgx.Identifier{"audit_logs"},
			[]string{"user_id", "username", "client_ip", "action", "target_path", "detail", "created_at"},
			pgx.CopyFromRows(rows),
		)
		if err != nil {
			log.Printf("[ERROR] pgx.CopyFrom audit_logs failed (%d rows): %v", len(rows), err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case ev, ok := <-s.auditCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, ev)
			if len(batch) >= 200 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-pruneTicker.C:
			pruneOldAuditLogs()
		}
	}
}

func stripPort(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if strings.HasPrefix(hostport, "[") {
		if idx := strings.Index(hostport, "]"); idx > 1 {
			return hostport[1:idx]
		}
	}
	if strings.Count(hostport, ":") == 1 {
		if idx := strings.LastIndex(hostport, ":"); idx > 0 {
			return hostport[:idx]
		}
	}
	return hostport
}

// HasAnyAdmin returns true if at least one enabled admin account exists.
func (s *Store) HasAnyAdmin(ctx context.Context) (bool, error) {
	var count int
	err := s.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_enabled = TRUE`).Scan(&count)
	return count > 0, err
}

// CreateUser hashes password with bcrypt and inserts a new user.
func (s *Store) CreateUser(ctx context.Context, username, password, role string, enabled bool) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, errors.New("username and password are required")
	}
	if role != "admin" && role != "user" {
		role = "user"
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	var u User
	err = s.Pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash, role, is_enabled)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id, username, password_hash, role, is_enabled, created_at, updated_at`,
		username, string(hash), role, enabled,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.IsEnabled, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// UpdateUser updates role, enabled flag, and optionally resets password if newPassword != "".
func (s *Store) UpdateUser(ctx context.Context, id int64, role string, enabled bool, newPassword string) error {
	if role != "admin" && role != "user" {
		role = "user"
	}
	if newPassword != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		_, err = s.Pool.Exec(ctx,
			`UPDATE users SET role = $1, is_enabled = $2, password_hash = $3, updated_at = NOW() WHERE id = $4`,
			role, enabled, string(hash), id,
		)
		return err
	}
	_, err := s.Pool.Exec(ctx,
		`UPDATE users SET role = $1, is_enabled = $2, updated_at = NOW() WHERE id = $3`,
		role, enabled, id,
	)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	return err
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT id, username, password_hash, role, is_enabled, created_at, updated_at FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.IsEnabled, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, u)
	}
	return list, rows.Err()
}

func (s *Store) CreateShare(ctx context.Context, name, hostPath string, quotaBytes int64) (*Share, error) {
	name = strings.TrimSpace(name)
	hostPath = strings.TrimSpace(hostPath)
	if name == "" || hostPath == "" {
		return nil, errors.New("share name and host_path are required")
	}
	var sh Share
	err := s.Pool.QueryRow(ctx,
		`INSERT INTO shares (name, host_path, quota_bytes)
		 VALUES ($1, $2, $3)
		 RETURNING id, name, host_path, quota_bytes, created_at`,
		name, hostPath, quotaBytes,
	).Scan(&sh.ID, &sh.Name, &sh.HostPath, &sh.QuotaBytes, &sh.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &sh, nil
}

func (s *Store) UpdateShare(ctx context.Context, id int64, name, hostPath string, quotaBytes int64) error {
	_, err := s.Pool.Exec(ctx,
		`UPDATE shares SET name = $1, host_path = $2, quota_bytes = $3 WHERE id = $4`,
		strings.TrimSpace(name), strings.TrimSpace(hostPath), quotaBytes, id,
	)
	return err
}

func (s *Store) DeleteShare(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM shares WHERE id = $1`, id)
	return err
}

func (s *Store) ListShares(ctx context.Context) ([]Share, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, name, host_path, quota_bytes, created_at FROM shares ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Share
	for rows.Next() {
		var sh Share
		if err := rows.Scan(&sh.ID, &sh.Name, &sh.HostPath, &sh.QuotaBytes, &sh.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, sh)
	}
	return list, rows.Err()
}

func (s *Store) SetPermission(ctx context.Context, userID, shareID int64, accessLevel string) error {
	switch accessLevel {
	case "read_write", "read_only", "deny":
	default:
		return errors.New("invalid access_level")
	}
	_, err := s.Pool.Exec(ctx,
		`INSERT INTO permissions (user_id, share_id, access_level)
		 VALUES ($1, $2, $3)
		 ON CONFLICT (user_id, share_id) DO UPDATE SET access_level = EXCLUDED.access_level`,
		userID, shareID, accessLevel,
	)
	return err
}

func (s *Store) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := s.Pool.Query(ctx, `SELECT user_id, share_id, access_level FROM permissions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.UserID, &p.ShareID, &p.AccessLevel); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

type AuditFilter struct {
	Action   string
	Username string
	From     *time.Time
	To       *time.Time
	Page     int
	PageSize int
}

func (s *Store) QueryAuditLogs(ctx context.Context, f AuditFilter) ([]AuditLogRow, int, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 50
	}

	var conds []string
	var args []interface{}
	idx := 1

	if f.Action != "" {
		conds = append(conds, fmt.Sprintf("action = $%d", idx))
		args = append(args, f.Action)
		idx++
	}
	if f.Username != "" {
		conds = append(conds, fmt.Sprintf("username ILIKE $%d", idx))
		args = append(args, "%"+f.Username+"%")
		idx++
	}
	if f.From != nil {
		conds = append(conds, fmt.Sprintf("created_at >= $%d", idx))
		args = append(args, *f.From)
		idx++
	}
	if f.To != nil {
		conds = append(conds, fmt.Sprintf("created_at <= $%d", idx))
		args = append(args, *f.To)
		idx++
	}

	whereSQL := ""
	if len(conds) > 0 {
		whereSQL = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	countSQL := "SELECT COUNT(*) FROM audit_logs " + whereSQL
	if err := s.Pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (f.Page - 1) * f.PageSize
	querySQL := fmt.Sprintf(
		`SELECT id, user_id, COALESCE(username, ''), COALESCE(HOST(client_ip), ''), action, COALESCE(target_path, ''), COALESCE(detail, '{}'::jsonb), created_at
		 FROM audit_logs %s
		 ORDER BY created_at DESC
		 LIMIT $%d OFFSET $%d`,
		whereSQL, idx, idx+1,
	)
	qArgs := append(append([]interface{}{}, args...), f.PageSize, offset)

	rows, err := s.Pool.Query(ctx, querySQL, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []AuditLogRow
	for rows.Next() {
		var r AuditLogRow
		if err := rows.Scan(&r.ID, &r.UserID, &r.Username, &r.ClientIP, &r.Action, &r.TargetPath, &r.Detail, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		list = append(list, r)
	}
	return list, total, rows.Err()
}
