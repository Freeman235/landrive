package acl

import (
	"context"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
	"landrive/server/internal/db"
	"landrive/shared/protocol"
)

type permKey struct {
	userID  int64
	shareID int64
}

// Cache holds full in-memory users, shares, and permission rules for microsecond hot-path authorization.
type Cache struct {
	store *db.Store
	mu    sync.RWMutex

	usersByName  map[string]db.User
	usersByID    map[int64]db.User
	sharesByName map[string]db.Share
	sharesByID   map[int64]db.Share
	perms        map[permKey]string
}

func NewCache(store *db.Store) *Cache {
	return &Cache{
		store:        store,
		usersByName:  make(map[string]db.User),
		usersByID:    make(map[int64]db.User),
		sharesByName: make(map[string]db.Share),
		sharesByID:   make(map[int64]db.Share),
		perms:        make(map[permKey]string),
	}
}

// Reload atomically refreshes the entire ACL snapshot from PostgreSQL.
func (c *Cache) Reload(ctx context.Context) error {
	users, err := c.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	shares, err := c.store.ListShares(ctx)
	if err != nil {
		return err
	}
	perms, err := c.store.ListPermissions(ctx)
	if err != nil {
		return err
	}

	uByName := make(map[string]db.User, len(users))
	uByID := make(map[int64]db.User, len(users))
	for _, u := range users {
		uByName[strings.ToLower(u.Username)] = u
		uByID[u.ID] = u
	}

	sByName := make(map[string]db.Share, len(shares))
	sByID := make(map[int64]db.Share, len(shares))
	for _, sh := range shares {
		sByName[strings.ToLower(sh.Name)] = sh
		sByID[sh.ID] = sh
	}

	pMap := make(map[permKey]string, len(perms))
	for _, p := range perms {
		pMap[permKey{userID: p.UserID, shareID: p.ShareID}] = p.AccessLevel
	}

	c.mu.Lock()
	c.usersByName = uByName
	c.usersByID = uByID
	c.sharesByName = sByName
	c.sharesByID = sByID
	c.perms = pMap
	c.mu.Unlock()
	return nil
}

// AuthenticateAdmin validates Web admin credentials.
func (c *Cache) AuthenticateAdmin(username, password string) (*db.User, bool) {
	c.mu.RLock()
	u, ok := c.usersByName[strings.ToLower(strings.TrimSpace(username))]
	c.mu.RUnlock()
	if !ok || !u.IsEnabled || u.Role != "admin" {
		return nil, false
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return nil, false
	}
	return &u, true
}

// AuthenticateShare validates client RPC AUTH against in-memory user & share ACL.
func (c *Cache) AuthenticateShare(username, password, shareName string) (*db.User, *db.Share, string, protocol.ErrCode) {
	c.mu.RLock()
	u, uOK := c.usersByName[strings.ToLower(strings.TrimSpace(username))]
	sh, sOK := c.sharesByName[strings.ToLower(strings.TrimSpace(shareName))]
	var level string
	if uOK && sOK {
		level = c.resolveLevelLocked(u, sh.ID)
	}
	c.mu.RUnlock()

	if !uOK || !u.IsEnabled {
		return nil, nil, "", protocol.ErrAuthFailed
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return nil, nil, "", protocol.ErrAuthFailed
	}
	if !sOK {
		return nil, nil, "", protocol.ErrNotFound
	}
	if level == protocol.AccessLevelDeny || level == "" {
		return &u, &sh, protocol.AccessLevelDeny, protocol.ErrPermissionDenied
	}
	return &u, &sh, level, protocol.ErrOK
}

// CheckAccess performs microsecond hot-path memory permission lookup for every file RPC.
func (c *Cache) CheckAccess(userID, shareID int64, requireWrite bool) (*db.Share, string, protocol.ErrCode) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	u, uOK := c.usersByID[userID]
	if !uOK || !u.IsEnabled {
		return nil, "", protocol.ErrPermissionDenied
	}
	sh, sOK := c.sharesByID[shareID]
	if !sOK {
		return nil, "", protocol.ErrNotFound
	}
	level := c.resolveLevelLocked(u, shareID)
	if level == protocol.AccessLevelDeny || level == "" {
		return nil, level, protocol.ErrPermissionDenied
	}
	if requireWrite && level != protocol.AccessLevelReadWrite {
		return nil, level, protocol.ErrReadOnlyShare
	}
	return &sh, level, protocol.ErrOK
}

// IsEnabledAdmin checks live user state in ACLCache so demoted/disabled admins lose privileges immediately.
func (c *Cache) IsEnabledAdmin(userID int64) bool {
	c.mu.RLock()
	u, ok := c.usersByID[userID]
	c.mu.RUnlock()
	return ok && u.IsEnabled && u.Role == "admin"
}

// ListSharesSnapshot returns all shares currently cached in memory.
func (c *Cache) ListSharesSnapshot() []db.Share {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]db.Share, 0, len(c.sharesByID))
	for _, sh := range c.sharesByID {
		out = append(out, sh)
	}
	return out
}

func (c *Cache) resolveLevelLocked(u db.User, shareID int64) string {
	lvl, exists := c.perms[permKey{userID: u.ID, shareID: shareID}]
	if exists {
		return lvl
	}
	if u.Role == "admin" {
		return protocol.AccessLevelReadWrite
	}
	return protocol.AccessLevelDeny
}
