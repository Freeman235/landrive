package handle

import (
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"landrive/shared/protocol"
)

const numShards = 32

// RevokeCallback pushes OP_HANDLE_REVOKED (0xF0) to the owning client session.
type RevokeCallback func(handleID uint64, relPath, reason string)

// ConflictCallback pushes OP_LOCK_CONFLICT_NOTIFY (0xF1) to a connected client session.
type ConflictCallback func(ev protocol.LockConflictNotifyPush)

// Entry mirrors the exact HandleTable schema in SPEC section 5.2.
// ioMu guards OSHandle against Windows handle-number reuse while I/O is in flight:
// I/O callers hold ioMu.RLock() via AcquireHandle/ReleaseHandle, while CloseHandleOnce acquires ioMu.Lock().
type Entry struct {
	HandleID       uint64
	SessionID      string
	UserID         int64
	Username       string
	ClientIP       string
	ClientHostname string
	ShareID        int64
	ShareName      string
	RelPath        string
	NormRelPath    string
	FullPath       string
	AccessMode     uint32
	ShareMode      uint32
	OpenedAt       time.Time
	lastActiveUnix atomic.Int64
	OSHandle       windows.Handle
	RevokePush     RevokeCallback

	ioMu      sync.RWMutex
	dirEnumMu sync.Mutex
	closed    bool
}

// LockDirEnum serializes handle-based directory enumeration (GetFileInformationByHandleEx) on this handle.
func (e *Entry) LockDirEnum() {
	e.dirEnumMu.Lock()
}

// UnlockDirEnum releases the directory enumeration lock on this handle.
func (e *Entry) UnlockDirEnum() {
	e.dirEnumMu.Unlock()
}

// AcquireHandle pins OSHandle under a shared read lock so CloseHandle cannot recycle it mid-syscall.
// Callers MUST pair every ok==true call with ReleaseHandle().
func (e *Entry) AcquireHandle() (windows.Handle, bool) {
	e.ioMu.RLock()
	if e.closed || e.OSHandle == 0 || e.OSHandle == windows.InvalidHandle {
		e.ioMu.RUnlock()
		return windows.InvalidHandle, false
	}
	return e.OSHandle, true
}

func (e *Entry) ReleaseHandle() {
	e.ioMu.RUnlock()
}

// CloseHandleOnce waits for in-flight Win32 I/O to finish and closes OSHandle exactly once.
func (e *Entry) CloseHandleOnce() {
	e.ioMu.Lock()
	if !e.closed && e.OSHandle != 0 && e.OSHandle != windows.InvalidHandle {
		e.closed = true
		h := e.OSHandle
		e.OSHandle = windows.InvalidHandle
		_ = windows.CloseHandle(h)
	} else {
		e.closed = true
	}
	e.ioMu.Unlock()
}

func (e *Entry) Touch() {
	e.lastActiveUnix.Store(time.Now().UnixNano())
}

func (e *Entry) LastActiveAt() time.Time {
	ns := e.lastActiveUnix.Load()
	if ns == 0 {
		return e.OpenedAt
	}
	return time.Unix(0, ns)
}

// EntryView is the JSON-serializable snapshot returned to the Web Admin monitor.
type EntryView struct {
	HandleID       uint64    `json:"handle_id"`
	SessionID      string    `json:"session_id"`
	UserID         int64     `json:"user_id"`
	Username       string    `json:"username"`
	ClientIP       string    `json:"client_ip"`
	ClientHostname string    `json:"client_hostname"`
	ShareID        int64     `json:"share_id"`
	ShareName      string    `json:"share_name"`
	RelPath        string    `json:"rel_path"`
	FullPath       string    `json:"full_path"`
	AccessMode     string    `json:"access_mode"`
	ShareMode      uint32    `json:"share_mode"`
	OpenedAt       time.Time `json:"opened_at"`
	LastActiveAt   time.Time `json:"last_active_at"`
	DurationSec    int64     `json:"duration_sec"`
}

type shard struct {
	mu    sync.RWMutex
	items map[uint64]*Entry
}

type sessionState struct {
	SessionID      string
	UserID         int64
	Username       string
	ClientIP       string
	ClientHostname string
	ShareID        int64
	ShareName      string
	ConnectedAt    time.Time
	lastSeenUnix   atomic.Int64
	CloseConn      func()
	NotifyConflict ConflictCallback
}

type pathKey struct {
	ShareID     int64
	NormRelPath string
}

// Table is a sharded in-memory HandleTable with an O(1) (ShareID, NormRelPath) secondary index,
// 30-second zombie session reaping, and force-unlock support.
// Lock-order invariant: whenever both locks are needed, ALWAYS acquire sh.mu BEFORE idxMu.
type Table struct {
	nextID   atomic.Uint64
	shards   [numShards]shard
	idxMu    sync.RWMutex
	pathIdx  map[pathKey]map[uint64]*Entry
	sessMu   sync.RWMutex
	sessions map[string]*sessionState
	timeout  time.Duration
	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewTable(heartbeatTimeout time.Duration) *Table {
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = 30 * time.Second
	}
	t := &Table{
		pathIdx:  make(map[pathKey]map[uint64]*Entry),
		sessions: make(map[string]*sessionState),
		timeout:  heartbeatTimeout,
		stopCh:   make(chan struct{}),
	}
	for i := 0; i < numShards; i++ {
		t.shards[i].items = make(map[uint64]*Entry)
	}
	go t.reaperLoop()
	return t
}

func (t *Table) Stop() {
	t.stopOnce.Do(func() {
		close(t.stopCh)

		// Close all active sessions first so clients unwind immediately during server shutdown.
		t.sessMu.Lock()
		conns := make([]func(), 0, len(t.sessions))
		for id, st := range t.sessions {
			if st.CloseConn != nil {
				conns = append(conns, st.CloseConn)
			}
			delete(t.sessions, id)
		}
		t.sessMu.Unlock()
		for _, fn := range conns {
			fn()
		}

		var entries []*Entry
		for i := 0; i < numShards; i++ {
			t.shards[i].mu.Lock()
			for id, e := range t.shards[i].items {
				entries = append(entries, e)
				delete(t.shards[i].items, id)
			}
			t.shards[i].mu.Unlock()
		}
		t.idxMu.Lock()
		t.pathIdx = make(map[pathKey]map[uint64]*Entry)
		t.idxMu.Unlock()
		for _, e := range entries {
			e.CloseHandleOnce()
		}
	})
}

func (t *Table) RegisterSession(sessionID string, userID int64, username, clientIP, hostname string, shareID int64, shareName string, closeFn func(), notifyFn ConflictCallback) {
	now := time.Now()
	st := &sessionState{
		SessionID:      sessionID,
		UserID:         userID,
		Username:       username,
		ClientIP:       clientIP,
		ClientHostname: hostname,
		ShareID:        shareID,
		ShareName:      shareName,
		ConnectedAt:    now,
		CloseConn:      closeFn,
		NotifyConflict: notifyFn,
	}
	st.lastSeenUnix.Store(now.UnixNano())
	t.sessMu.Lock()
	t.sessions[sessionID] = st
	t.sessMu.Unlock()
}

func (t *Table) TouchSession(sessionID string) {
	t.sessMu.RLock()
	st, ok := t.sessions[sessionID]
	t.sessMu.RUnlock()
	if ok {
		st.lastSeenUnix.Store(time.Now().UnixNano())
	}
}

func (t *Table) UnregisterSession(sessionID string) int {
	t.sessMu.Lock()
	delete(t.sessions, sessionID)
	t.sessMu.Unlock()
	return t.CloseSessionHandles(sessionID)
}

// KickUserSessions immediately disconnects all RPC sessions and closes open handles for userID
// (used when an admin disables, deletes, demotes, or resets a user's password).
func (t *Table) KickUserSessions(userID int64) int {
	return t.kickMatchingSessions(func(st *sessionState) bool {
		return st.UserID == userID
	})
}

// KickShareUserSessions disconnects active sessions for a specific (userID, shareID) pair (e.g. permission set to deny).
func (t *Table) KickShareUserSessions(userID, shareID int64) int {
	return t.kickMatchingSessions(func(st *sessionState) bool {
		return st.UserID == userID && st.ShareID == shareID
	})
}

// KickShareSessions disconnects all active sessions mounted on shareID (e.g. share deleted).
func (t *Table) KickShareSessions(shareID int64) int {
	return t.kickMatchingSessions(func(st *sessionState) bool {
		return st.ShareID == shareID
	})
}

func (t *Table) kickMatchingSessions(match func(*sessionState) bool) int {
	var kicked []*sessionState
	t.sessMu.Lock()
	for id, st := range t.sessions {
		if match(st) {
			kicked = append(kicked, st)
			delete(t.sessions, id)
		}
	}
	t.sessMu.Unlock()

	for _, st := range kicked {
		t.CloseSessionHandles(st.SessionID)
		if st.CloseConn != nil {
			st.CloseConn()
		}
	}
	return len(kicked)
}

func (t *Table) OnlineSessionCount() int {
	t.sessMu.RLock()
	defer t.sessMu.RUnlock()
	return len(t.sessions)
}

// Put registers a newly opened Windows file handle and returns its assigned HandleID.
func (t *Table) Put(e *Entry) uint64 {
	id := t.nextID.Add(1)
	now := time.Now()
	e.HandleID = id
	e.NormRelPath = normalizeRelForMatch(e.RelPath)
	if e.OpenedAt.IsZero() {
		e.OpenedAt = now
	}
	e.lastActiveUnix.Store(now.UnixNano())

	key := pathKey{ShareID: e.ShareID, NormRelPath: e.NormRelPath}
	sh := &t.shards[id%numShards]
	sh.mu.Lock()
	sh.items[id] = e
	t.idxMu.Lock()
	bucket := t.pathIdx[key]
	if bucket == nil {
		bucket = make(map[uint64]*Entry, 1)
		t.pathIdx[key] = bucket
	}
	bucket[id] = e
	t.idxMu.Unlock()
	sh.mu.Unlock()
	return id
}

func (t *Table) removeFromIndexLocked(e *Entry) {
	key := pathKey{ShareID: e.ShareID, NormRelPath: e.NormRelPath}
	if bucket := t.pathIdx[key]; bucket != nil {
		delete(bucket, e.HandleID)
		if len(bucket) == 0 {
			delete(t.pathIdx, key)
		}
	}
}

// UpdatePath atomically updates RelPath, NormRelPath, FullPath, and the pathIdx secondary index for an open handle.
// Lock order strictly follows sh.mu -> idxMu.
func (t *Table) UpdatePath(id uint64, sessionID, relPath, fullPath string) bool {
	sh := &t.shards[id%numShards]
	sh.mu.Lock()
	e, ok := sh.items[id]
	if !ok || (sessionID != "" && e.SessionID != sessionID) {
		sh.mu.Unlock()
		return false
	}
	t.idxMu.Lock()
	t.removeFromIndexLocked(e)
	e.RelPath = relPath
	e.NormRelPath = normalizeRelForMatch(relPath)
	e.FullPath = fullPath
	newKey := pathKey{ShareID: e.ShareID, NormRelPath: e.NormRelPath}
	bucket := t.pathIdx[newKey]
	if bucket == nil {
		bucket = make(map[uint64]*Entry, 1)
		t.pathIdx[newKey] = bucket
	}
	bucket[id] = e
	t.idxMu.Unlock()
	sh.mu.Unlock()
	return true
}

// Get retrieves an open handle entry and updates its activity timestamp.
func (t *Table) Get(id uint64) (*Entry, bool) {
	sh := &t.shards[id%numShards]
	sh.mu.RLock()
	e, ok := sh.items[id]
	sh.mu.RUnlock()
	if ok {
		e.Touch()
	}
	return e, ok
}

// CloseAndDelete removes an entry owned by sessionID and closes its Windows OSHandle.
func (t *Table) CloseAndDelete(id uint64, sessionID string) bool {
	sh := &t.shards[id%numShards]
	sh.mu.Lock()
	e, ok := sh.items[id]
	if !ok || (sessionID != "" && e.SessionID != sessionID) {
		sh.mu.Unlock()
		return false
	}
	delete(sh.items, id)
	t.idxMu.Lock()
	t.removeFromIndexLocked(e)
	t.idxMu.Unlock()
	sh.mu.Unlock()

	e.CloseHandleOnce()
	return true
}

// ForceUnlock implements SPEC section 5.2 admin force-unlock:
// removes entry from HandleTable -> safely closes windows.Handle once in-flight I/O unwinds -> pushes OP_HANDLE_REVOKED.
func (t *Table) ForceUnlock(id uint64) (*EntryView, bool) {
	sh := &t.shards[id%numShards]
	sh.mu.Lock()
	e, ok := sh.items[id]
	if !ok {
		sh.mu.Unlock()
		return nil, false
	}
	delete(sh.items, id)
	t.idxMu.Lock()
	t.removeFromIndexLocked(e)
	t.idxMu.Unlock()
	sh.mu.Unlock()

	e.CloseHandleOnce()

	if e.RevokePush != nil {
		go e.RevokePush(e.HandleID, e.RelPath, "revoked_by_administrator")
	}
	view := toView(e, time.Now())
	return &view, true
}

// CloseSessionHandles closes and cleans up all handles belonging to an expired or disconnected session.
func (t *Table) CloseSessionHandles(sessionID string) int {
	var toClose []*Entry
	for i := 0; i < numShards; i++ {
		sh := &t.shards[i]
		sh.mu.Lock()
		for id, e := range sh.items {
			if e.SessionID == sessionID {
				toClose = append(toClose, e)
				delete(sh.items, id)
				t.idxMu.Lock()
				t.removeFromIndexLocked(e)
				t.idxMu.Unlock()
			}
		}
		sh.mu.Unlock()
	}
	for _, e := range toClose {
		e.CloseHandleOnce()
	}
	return len(toClose)
}

// ActiveHandleCount returns the total count of active open handles across all shards.
func (t *Table) ActiveHandleCount() int {
	total := 0
	for i := 0; i < numShards; i++ {
		sh := &t.shards[i]
		sh.mu.RLock()
		total += len(sh.items)
		sh.mu.RUnlock()
	}
	return total
}

// HasPath checks whether a normalized full host path is currently open in HandleTable.
func (t *Table) HasPath(fullPath string) bool {
	target := strings.ToLower(fullPath)
	for i := 0; i < numShards; i++ {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, e := range sh.items {
			if strings.ToLower(e.FullPath) == target {
				sh.mu.RUnlock()
				return true
			}
		}
		sh.mu.RUnlock()
	}
	return false
}

// FindSessionWriteHandle finds an existing write-capable handle owned by the same session on (shareID, relPath) in O(1).
// Used so a single client session (e.g. PowerPoint opening multiple RW handles) does not self-deadlock on NTFS ShareMode.
func (t *Table) FindSessionWriteHandle(shareID int64, relPath, sessionID string) (windows.Handle, bool) {
	key := pathKey{ShareID: shareID, NormRelPath: normalizeRelForMatch(relPath)}
	var candidate *Entry
	t.idxMu.RLock()
	for _, e := range t.pathIdx[key] {
		if e.SessionID == sessionID && (e.AccessMode&0x40000006) != 0 {
			candidate = e
			break
		}
	}
	if candidate == nil {
		t.idxMu.RUnlock()
		return windows.InvalidHandle, false
	}
	oh, hOK := candidate.AcquireHandle()
	t.idxMu.RUnlock()
	if !hOK {
		return windows.InvalidHandle, false
	}
	defer candidate.ReleaseHandle()
	var dup windows.Handle
	curProc := windows.CurrentProcess()
	if err := windows.DuplicateHandle(curProc, oh, curProc, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return windows.InvalidHandle, false
	}
	return dup, true
}

// FindConflictingHandle locates an active handle matching (shareID, relPath) owned by ANOTHER session in O(1), preferring write locks.
func (t *Table) FindConflictingHandle(shareID int64, relPath, excludeSessionID string) (*EntryView, ConflictCallback) {
	key := pathKey{ShareID: shareID, NormRelPath: normalizeRelForMatch(relPath)}
	var fallback *Entry
	var best *Entry

	t.idxMu.RLock()
	for _, e := range t.pathIdx[key] {
		if e.SessionID == excludeSessionID {
			continue
		}
		if (e.AccessMode & 0x40010006) != 0 {
			best = e
			break
		}
		if fallback == nil {
			fallback = e
		}
	}
	chosen := best
	if chosen == nil {
		chosen = fallback
	}
	if chosen == nil {
		t.idxMu.RUnlock()
		return nil, nil
	}
	view := toView(chosen, time.Now())
	chosenSess := chosen.SessionID
	t.idxMu.RUnlock()

	var notifyFn ConflictCallback
	t.sessMu.RLock()
	if st, ok := t.sessions[chosenSess]; ok {
		notifyFn = st.NotifyConflict
	}
	t.sessMu.RUnlock()
	return &view, notifyFn
}

// ListByShareAndPath returns active handles filtered by optional shareID and relative path prefix.
func (t *Table) ListByShareAndPath(shareID int64, relPath string) []EntryView {
	normRel := normalizeRelForMatch(relPath)
	all := t.List("")
	if shareID == 0 && normRel == "" {
		return all
	}
	out := make([]EntryView, 0, len(all))
	for _, h := range all {
		if shareID != 0 && h.ShareID != shareID {
			continue
		}
		if normRel != "" {
			hr := normalizeRelForMatch(h.RelPath)
			if hr != normRel && !strings.HasPrefix(hr, normRel+"/") {
				continue
			}
		}
		out = append(out, h)
	}
	return out
}

func normalizeRelForMatch(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	p = strings.Trim(p, "/")
	return strings.ToLower(p)
}

// List snapshots all open handles with optional search query filtering on filename or username.
func (t *Table) List(query string) []EntryView {
	q := strings.ToLower(strings.TrimSpace(query))
	now := time.Now()
	var out []EntryView

	for i := 0; i < numShards; i++ {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, e := range sh.items {
			if q != "" {
				if !strings.Contains(strings.ToLower(e.RelPath), q) &&
					!strings.Contains(strings.ToLower(e.Username), q) &&
					!strings.Contains(strings.ToLower(e.ClientHostname), q) &&
					!strings.Contains(strings.ToLower(e.ShareName), q) {
					continue
				}
			}
			out = append(out, toView(e, now))
		}
		sh.mu.RUnlock()
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].OpenedAt.After(out[j].OpenedAt)
	})
	return out
}

func (t *Table) reaperLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stopCh:
			return
		case now := <-ticker.C:
			var expired []*sessionState
			t.sessMu.RLock()
			for _, st := range t.sessions {
				lastSeen := time.Unix(0, st.lastSeenUnix.Load())
				if now.Sub(lastSeen) > t.timeout {
					expired = append(expired, st)
				}
			}
			t.sessMu.RUnlock()

			for _, st := range expired {
				t.sessMu.Lock()
				delete(t.sessions, st.SessionID)
				t.sessMu.Unlock()

				closed := t.CloseSessionHandles(st.SessionID)
				if st.CloseConn != nil {
					st.CloseConn()
				}
				log.Printf("[INFO] reaped timed-out session=%s user=%s ip=%s closed_handles=%d",
					st.SessionID, st.Username, st.ClientIP, closed)
			}
		}
	}
}

func toView(e *Entry, now time.Time) EntryView {
	mode := "READ"
	if e.AccessMode&0x40000000 != 0 || e.AccessMode&0x00010000 != 0 {
		if e.AccessMode&0x80000000 != 0 {
			mode = "READ_WRITE"
		} else {
			mode = "WRITE"
		}
	}
	dur := int64(now.Sub(e.OpenedAt).Seconds())
	if dur < 0 {
		dur = 0
	}
	return EntryView{
		HandleID:       e.HandleID,
		SessionID:      e.SessionID,
		UserID:         e.UserID,
		Username:       e.Username,
		ClientIP:       e.ClientIP,
		ClientHostname: e.ClientHostname,
		ShareID:        e.ShareID,
		ShareName:      e.ShareName,
		RelPath:        e.RelPath,
		FullPath:       e.FullPath,
		AccessMode:     mode,
		ShareMode:      e.ShareMode,
		OpenedAt:       e.OpenedAt,
		LastActiveAt:   e.LastActiveAt(),
		DurationSec:    dur,
	}
}
