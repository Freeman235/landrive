//go:build windows

package rpc

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/sys/windows"
	"landrive/server/internal/acl"
	"landrive/server/internal/cert"
	"landrive/server/internal/db"
	"landrive/server/internal/handle"
	"landrive/server/internal/notify"
	"landrive/server/internal/winfs"
	"landrive/shared/protocol"
)

const (
	readFramePrefixBytes = protocol.FrameHeaderSize + 4 // 12B frame header + 4B ErrCode
	pooledReadBufSize    = readFramePrefixBytes + int(protocol.MaxChunkSize)
	unauthedConnTimeout  = 15 * time.Second
	authFailWindow       = 1 * time.Minute
	authMaxFailsPerIP    = 15

	// Fine-grained NT write access mask covering GENERIC_WRITE, GENERIC_ALL, WRITE_OWNER, WRITE_DAC,
	// DELETE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, FILE_APPEND_DATA, and FILE_WRITE_DATA.
	ntWriteAccessMask uint32 = 0x500D0116

	allServerCaps uint32 = protocol.ServerCapCanonicalPath |
		protocol.ServerCapNativeOpenFlags |
		protocol.ServerCapBasicInfoByHandle |
		protocol.ServerCapCleanupDelete |
		protocol.ServerCapReadDirPattern |
		protocol.ServerCapReadDirFileID
)

var readBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pooledReadBufSize)
		return &b
	},
}

type failWindow struct {
	count   int
	resetAt time.Time
}

// Server accepts TLS 1.3 connections and multiplexes concurrent file I/O streams over yamux.
type Server struct {
	listenAddr  string
	certBundle  *cert.Bundle
	store       *db.Store
	aclCache    *acl.Cache
	handleTable *handle.Table
	notifyHub   *notify.Hub

	ln       net.Listener
	stopOnce sync.Once

	connsMu     sync.Mutex
	activeConns map[*yamux.Session]struct{}

	authLimitMu sync.Mutex
	authFails   map[string]*failWindow
}

type authSession struct {
	sessionID      string
	userID         int64
	username       string
	role           string
	shareID        int64
	shareName      string
	clientIP       string
	clientHostname string
	notifyPush     handle.ConflictCallback
}

type connContext struct {
	yamuxSess *yamux.Session
	remoteIP  string
	authed    atomic.Pointer[authSession]
}

func NewServer(listenAddr string, bundle *cert.Bundle, store *db.Store, aclCache *acl.Cache, ht *handle.Table, hub *notify.Hub) *Server {
	return &Server{
		listenAddr:  listenAddr,
		certBundle:  bundle,
		store:       store,
		aclCache:    aclCache,
		handleTable: ht,
		notifyHub:   hub,
		activeConns: make(map[*yamux.Session]struct{}),
		authFails:   make(map[string]*failWindow),
	}
}

func (s *Server) Start() error {
	ln, err := tls.Listen("tcp", s.listenAddr, s.certBundle.ServerTLSConfig())
	if err != nil {
		return err
	}
	s.ln = ln
	log.Printf("[INFO] LanDrive TLS 1.3 RPC listening on %s (SHA-256 Fingerprint: %s)",
		s.listenAddr, s.certBundle.FingerprintPretty)

	go s.acceptLoop()
	return nil
}

func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		if s.ln != nil {
			_ = s.ln.Close()
		}
		s.connsMu.Lock()
		conns := make([]*yamux.Session, 0, len(s.activeConns))
		for ym := range s.activeConns {
			conns = append(conns, ym)
		}
		s.activeConns = make(map[*yamux.Session]struct{})
		s.connsMu.Unlock()
		for _, ym := range conns {
			_ = ym.Close()
		}
	})
}

func (s *Server) isAuthRateLimited(remoteAddr string) bool {
	ip := extractIPOnly(remoteAddr)
	now := time.Now()
	s.authLimitMu.Lock()
	defer s.authLimitMu.Unlock()
	if fw, ok := s.authFails[ip]; ok {
		if now.Before(fw.resetAt) {
			return fw.count >= authMaxFailsPerIP
		}
		delete(s.authFails, ip)
	}
	return false
}

func (s *Server) recordAuthFailure(remoteAddr string) {
	ip := extractIPOnly(remoteAddr)
	now := time.Now()
	s.authLimitMu.Lock()
	defer s.authLimitMu.Unlock()
	if len(s.authFails) > 1024 {
		for k, v := range s.authFails {
			if !now.Before(v.resetAt) {
				delete(s.authFails, k)
			}
		}
	}
	fw, ok := s.authFails[ip]
	if !ok || !now.Before(fw.resetAt) {
		s.authFails[ip] = &failWindow{count: 1, resetAt: now.Add(authFailWindow)}
		return
	}
	fw.count++
}

func (s *Server) clearAuthFailures(remoteAddr string) {
	ip := extractIPOnly(remoteAddr)
	s.authLimitMu.Lock()
	delete(s.authFails, ip)
	s.authLimitMu.Unlock()
}

func extractIPOnly(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(rawConn net.Conn) {
	defer rawConn.Close()

	tlsConn, ok := rawConn.(*tls.Conn)
	if ok {
		_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		_ = tlsConn.SetDeadline(time.Time{})
	}

	ymCfg := yamux.DefaultConfig()
	ymCfg.MaxStreamWindowSize = 4 * 1024 * 1024
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 15 * time.Second
	ymCfg.LogOutput = io.Discard

	ymSess, err := yamux.Server(rawConn, ymCfg)
	if err != nil {
		return
	}
	s.connsMu.Lock()
	s.activeConns[ymSess] = struct{}{}
	s.connsMu.Unlock()
	defer func() {
		s.connsMu.Lock()
		delete(s.activeConns, ymSess)
		s.connsMu.Unlock()
		_ = ymSess.Close()
	}()

	cc := &connContext{
		yamuxSess: ymSess,
		remoteIP:  rawConn.RemoteAddr().String(),
	}
	// Disconnect idle unauthenticated connections after 15s so rogue TCP/TLS sockets cannot leak goroutines.
	authTimer := time.AfterFunc(unauthedConnTimeout, func() {
		if cc.authed.Load() == nil {
			_ = ymSess.Close()
		}
	})
	defer authTimer.Stop()

	defer func() {
		if a := cc.authed.Load(); a != nil {
			closed := s.handleTable.UnregisterSession(a.sessionID)
			if closed > 0 {
				log.Printf("[INFO] session disconnected session=%s user=%s cleaned_handles=%d",
					a.sessionID, a.username, closed)
			}
		}
	}()

	for {
		stream, err := ymSess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleStream(cc, stream)
	}
}

func (s *Server) pushRevoke(ymSess *yamux.Session, handleID uint64, relPath, reason string) {
	stream, err := ymSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = protocol.WriteJSONFrame(stream, protocol.OpHandleRevoked, 0, protocol.HandleRevokedPush{
		HandleID: handleID,
		RelPath:  relPath,
		Reason:   reason,
	})
}

func (s *Server) pushLockConflict(ymSess *yamux.Session, ev protocol.LockConflictNotifyPush) {
	stream, err := ymSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = protocol.WriteJSONFrame(stream, protocol.OpLockConflictNotify, 0, ev)
}

func (s *Server) handleStream(cc *connContext, stream net.Conn) {
	defer stream.Close()
	for {
		frame, err := protocol.ReadFrame(stream)
		if err != nil {
			return
		}
		if err := s.dispatchFrame(cc, stream, frame); err != nil {
			return
		}
	}
}

func (s *Server) dispatchFrame(cc *connContext, stream net.Conn, f *protocol.Frame) error {
	if f.OpCode == protocol.OpAuth {
		return s.handleAuth(cc, stream, f)
	}

	sess := cc.authed.Load()
	if sess == nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.BaseResp{
			Code:    protocol.ErrAuthFailed,
			Message: "unauthenticated session",
		})
	}
	s.handleTable.TouchSession(sess.sessionID)

	switch f.OpCode {
	case protocol.OpHeartbeat:
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.HeartbeatResp{
			BaseResp:         protocol.BaseResp{Code: protocol.ErrOK},
			ServerTimeUnixMs: time.Now().UnixMilli(),
		})
	case protocol.OpStatFS:
		return s.handleStatFS(sess, stream, f)
	case protocol.OpGetAttr:
		return s.handleGetAttr(sess, stream, f)
	case protocol.OpReadDir:
		return s.handleReadDir(sess, stream, f)
	case protocol.OpMkdirRmdir:
		return s.handleMkdirRmdir(sess, stream, f)
	case protocol.OpOpenCreate:
		return s.handleOpenCreate(cc, sess, stream, f)
	case protocol.OpClose:
		return s.handleClose(sess, stream, f)
	case protocol.OpRead:
		return s.handleRead(sess, stream, f)
	case protocol.OpWrite:
		return s.handleWrite(sess, stream, f)
	case protocol.OpFlush:
		return s.handleFlush(sess, stream, f)
	case protocol.OpTruncate:
		return s.handleTruncate(sess, stream, f)
	case protocol.OpRename:
		return s.handleRename(sess, stream, f)
	case protocol.OpUnlink:
		return s.handleUnlink(sess, stream, f)
	case protocol.OpSetTimes:
		return s.handleSetTimes(sess, stream, f)
	case protocol.OpSetDelete:
		return s.handleSetDelete(sess, stream, f)
	case protocol.OpListLocks:
		return s.handleListLocks(sess, stream, f)
	case protocol.OpForceUnlock:
		return s.handleForceUnlock(sess, stream, f)
	default:
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.BaseResp{
			Code:    protocol.ErrNotSupported,
			Message: "unknown opcode",
		})
	}
}

func (s *Server) handleAuth(cc *connContext, stream net.Conn, f *protocol.Frame) error {
	if cc.authed.Load() != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg, Message: "session already authenticated"},
		})
	}
	if s.isAuthRateLimited(cc.remoteIP) {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrAuthFailed, Message: "too many failed authentication attempts, please retry later"},
		})
	}
	var req protocol.AuthReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg, Message: "invalid auth payload"},
		})
	}

	u, sh, level, code := s.aclCache.AuthenticateShare(req.Username, req.Password, req.ShareName)
	if code != protocol.ErrOK {
		if code == protocol.ErrAuthFailed {
			s.recordAuthFailure(cc.remoteIP)
		}
		s.store.EnqueueAudit(db.AuditEvent{
			Username:   req.Username,
			ClientIP:   cc.remoteIP,
			Action:     "LOGIN",
			TargetPath: req.ShareName,
			Detail: map[string]interface{}{
				"success":         false,
				"client_hostname": req.ClientHostname,
				"err_code":        code,
			},
		})
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
			BaseResp: protocol.BaseResp{Code: code, Message: "authentication or permission check failed"},
		})
	}
	s.clearAuthFailures(cc.remoteIP)

	sessID := newSessionID()
	ymSess := cc.yamuxSess
	displayIP := formatClientIPForDisplay(cc.remoteIP)
	displayHost := formatClientHostForDisplay(req.ClientHostname, cc.remoteIP)
	notifyFn := func(ev protocol.LockConflictNotifyPush) {
		go s.pushLockConflict(ymSess, ev)
	}
	as := &authSession{
		sessionID:      sessID,
		userID:         u.ID,
		username:       u.Username,
		role:           u.Role,
		shareID:        sh.ID,
		shareName:      sh.Name,
		clientIP:       displayIP,
		clientHostname: displayHost,
		notifyPush:     notifyFn,
	}
	if !cc.authed.CompareAndSwap(nil, as) {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg, Message: "session already authenticated"},
		})
	}
	s.handleTable.RegisterSession(sessID, u.ID, u.Username, displayIP, displayHost, sh.ID, sh.Name, func() {
		_ = cc.yamuxSess.Close()
	}, notifyFn)

	uid := u.ID
	s.store.EnqueueAudit(db.AuditEvent{
		UserID:     &uid,
		Username:   u.Username,
		ClientIP:   cc.remoteIP,
		Action:     "LOGIN",
		TargetPath: sh.Name,
		Detail: map[string]interface{}{
			"success":         true,
			"role":            u.Role,
			"access_level":    level,
			"client_hostname": displayHost,
		},
	})

	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.AuthResp{
		BaseResp:    protocol.BaseResp{Code: protocol.ErrOK},
		SessionID:   sessID,
		UserID:      u.ID,
		ShareID:     sh.ID,
		Role:        u.Role,
		AccessLevel: level,
		QuotaBytes:  sh.QuotaBytes,
		ServerCaps:  allServerCaps,
	})
}

func (s *Server) handleStatFS(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, false)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.StatFSResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}
	total, free, avail, fsCode := winfs.StatFS(sh.HostPath, sh.QuotaBytes)
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.StatFSResp{
		BaseResp:   protocol.BaseResp{Code: fsCode},
		TotalBytes: total,
		FreeBytes:  free,
		AvailBytes: avail,
	})
}

func (s *Server) handleGetAttr(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.GetAttrReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.GetAttrResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, false)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.GetAttrResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}

	if req.HandleID != 0 {
		if entry, ok := s.handleTable.Get(req.HandleID); ok && entry.SessionID == sess.sessionID {
			if oh, hOK := entry.AcquireHandle(); hOK {
				attr, aCode := winfs.GetAttrByHandle(oh, filepath.Base(entry.FullPath))
				entry.ReleaseHandle()
				return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.GetAttrResp{
					BaseResp: protocol.BaseResp{Code: aCode},
					Attr:     attr,
				})
			}
		}
	}

	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.GetAttrResp{
			BaseResp: protocol.BaseResp{Code: pCode},
		})
	}
	attr, aCode := winfs.GetAttr(fullPath)
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.GetAttrResp{
		BaseResp: protocol.BaseResp{Code: aCode},
		Attr:     attr,
	})
}

func (s *Server) handleReadDir(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.ReadDirReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ReadDirResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, false)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ReadDirResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}
	if req.HandleID != 0 && req.Pattern == "" {
		if entry, ok := s.handleTable.Get(req.HandleID); ok && entry.SessionID == sess.sessionID {
			entry.LockDirEnum()
			if oh, hOK := entry.AcquireHandle(); hOK {
				entries, hasMore, rCode := winfs.ReadDirByHandle(oh, req.Restart, req.Limit)
				entry.ReleaseHandle()
				entry.UnlockDirEnum()
				if rCode != protocol.ErrNotSupported && !(req.Restart && rCode == protocol.ErrPermissionDenied) {
					return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ReadDirResp{
						BaseResp:   protocol.BaseResp{Code: rCode},
						Entries:    entries,
						HasMore:    hasMore,
						NextOffset: req.Offset + len(entries),
					})
				}
			} else {
				entry.UnlockDirEnum()
			}
		}
	}

	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ReadDirResp{
			BaseResp: protocol.BaseResp{Code: pCode},
		})
	}
	entries, hasMore, nextOffset, rCode := winfs.ReadDirPagedWithPattern(fullPath, req.Pattern, req.Offset, req.Limit)
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ReadDirResp{
		BaseResp:   protocol.BaseResp{Code: rCode},
		Entries:    entries,
		HasMore:    hasMore,
		NextOffset: nextOffset,
	})
}

func (s *Server) handleMkdirRmdir(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.MkdirRmdirReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.MkdirRmdirResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.MkdirRmdirResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}
	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK || fullPath == sh.HostPath {
		if pCode == protocol.ErrOK {
			pCode = protocol.ErrPermissionDenied
		}
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.MkdirRmdirResp{
			BaseResp: protocol.BaseResp{Code: pCode},
		})
	}
	var opCode protocol.ErrCode
	if req.IsRmdir {
		opCode = winfs.Rmdir(fullPath)
		if opCode == protocol.ErrOK {
			uid := sess.userID
			s.store.EnqueueAudit(db.AuditEvent{
				UserID:     &uid,
				Username:   sess.username,
				ClientIP:   sess.clientIP,
				Action:     "DELETE",
				TargetPath: sess.shareName + ":" + req.RelPath,
				Detail:     map[string]interface{}{"type": "directory"},
			})
		}
	} else {
		opCode = winfs.Mkdir(fullPath)
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.MkdirRmdirResp{
		BaseResp: protocol.BaseResp{Code: opCode},
	})
}

func (s *Server) handleOpenCreate(cc *connContext, sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.OpenCreateReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.OpenCreateResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}

	wantsWrite := (req.DesiredAccess&ntWriteAccessMask) != 0 ||
		req.CreationDisposition != protocol.OpenExisting ||
		(req.OpenFlags&protocol.OpenFlagDeleteOnClose) != 0 ||
		req.AllocationSize > 0

	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, wantsWrite)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.OpenCreateResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}

	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.OpenCreateResp{
			BaseResp: protocol.BaseResp{Code: pCode},
		})
	}

	osHandle, attr, openAction, oCode := winfs.OpenFilePassthroughEx(
		fullPath,
		req.DesiredAccess,
		req.ShareMode,
		req.CreationDisposition,
		req.Attributes,
		req.OpenFlags,
		req.AllocationSize,
	)
	var canonicalRel string
	if oCode == protocol.ErrOK {
		var vCode protocol.ErrCode
		canonicalRel, vCode = winfs.VerifyAndNormalizeHandle(osHandle, sh.HostPath)
		if vCode != protocol.ErrOK {
			_ = windows.CloseHandle(osHandle)
			osHandle = windows.InvalidHandle
			oCode = vCode
		}
	}
	if oCode == protocol.ErrSharingViolation && wantsWrite && req.CreationDisposition != protocol.CreateNew {
		// Same-session multi-handle compatibility (e.g. PowerPoint/Office opening 2 RW handles from the same client):
		// NTFS ShareMode stays strict against OTHER sessions and host processes, while reusing our own session's write handle via DuplicateHandle.
		// Only permitted when the current request itself already passed write ACL authorization (wantsWrite == true).
		if dupHandle, ok := s.handleTable.FindSessionWriteHandle(sh.ID, req.RelPath, sess.sessionID); ok {
			if req.CreationDisposition == protocol.CreateAlways || req.CreationDisposition == protocol.TruncateExisting {
				_ = winfs.TruncateHandle(dupHandle, 0)
			}
			dupAttr, dCode := winfs.GetAttrByHandle(dupHandle, filepath.Base(fullPath))
			if dCode == protocol.ErrOK {
				osHandle = dupHandle
				attr = dupAttr
				openAction = protocol.OpenActionOpened
				canonicalRel, _ = winfs.VerifyAndNormalizeHandle(osHandle, sh.HostPath)
				oCode = protocol.ErrOK
			} else {
				_ = windows.CloseHandle(dupHandle)
			}
		}
	}
	if oCode != protocol.ErrOK {
		var msg string
		if oCode == protocol.ErrSharingViolation {
			msg = s.emitLockConflict(sess, sh.ID, sh.Name, req.RelPath, fullPath)
		}
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.OpenCreateResp{
			BaseResp: protocol.BaseResp{Code: oCode, Message: msg},
		})
	}

	ymSess := cc.yamuxSess
	hid := s.handleTable.Put(&handle.Entry{
		SessionID:      sess.sessionID,
		UserID:         sess.userID,
		Username:       sess.username,
		ClientIP:       sess.clientIP,
		ClientHostname: sess.clientHostname,
		ShareID:        sess.shareID,
		ShareName:      sess.shareName,
		RelPath:        req.RelPath,
		FullPath:       fullPath,
		AccessMode:     req.DesiredAccess,
		ShareMode:      req.ShareMode,
		OpenedAt:       time.Now(),
		OSHandle:       osHandle,
		RevokePush: func(handleID uint64, relPath, reason string) {
			s.pushRevoke(ymSess, handleID, relPath, reason)
		},
	})

	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.OpenCreateResp{
		BaseResp:         protocol.BaseResp{Code: protocol.ErrOK},
		HandleID:         hid,
		Attr:             attr,
		CanonicalRelPath: canonicalRel,
		OpenAction:       openAction,
	})
}

func (s *Server) handleClose(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.CloseReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	if !req.DeleteOnClose {
		s.handleTable.CloseAndDelete(req.HandleID, sess.sessionID)
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrOK},
		})
	}

	sh, _, aCode := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if aCode != protocol.ErrOK {
		s.handleTable.CloseAndDelete(req.HandleID, sess.sessionID)
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
			BaseResp: protocol.BaseResp{Code: aCode},
		})
	}
	entry, ok := s.handleTable.Get(req.HandleID)
	if !ok || entry.SessionID != sess.sessionID {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidHandle},
		})
	}
	cleanFull := filepath.Clean(entry.FullPath)
	cleanRoot := filepath.Clean(sh.HostPath)
	if strings.EqualFold(cleanFull, cleanRoot) {
		s.handleTable.CloseAndDelete(req.HandleID, sess.sessionID)
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied, Message: "cannot delete share root"},
		})
	}

	relPath := entry.RelPath
	var delCode protocol.ErrCode = protocol.ErrInvalidHandle
	isDir := false
	if oh, hOK := entry.AcquireHandle(); hOK {
		if attr, gCode := winfs.GetAttrByHandle(oh, filepath.Base(cleanFull)); gCode == protocol.ErrOK {
			isDir = attr.IsDir
		}
		delCode = winfs.SetDeleteDispositionByHandle(oh, true)
		entry.ReleaseHandle()
	}
	s.handleTable.CloseAndDelete(req.HandleID, sess.sessionID)

	if delCode == protocol.ErrPermissionDenied || delCode == protocol.ErrNotSupported || delCode == protocol.ErrInvalidHandle {
		if isDir {
			delCode = winfs.Rmdir(cleanFull)
		} else {
			delCode = winfs.Unlink(cleanFull)
		}
	}
	var msg string
	if delCode == protocol.ErrSharingViolation {
		msg = s.emitLockConflict(sess, sh.ID, sh.Name, relPath, cleanFull)
	}
	if delCode == protocol.ErrOK {
		uid := sess.userID
		typ := "file"
		if isDir {
			typ = "directory"
		}
		s.store.EnqueueAudit(db.AuditEvent{
			UserID:     &uid,
			Username:   sess.username,
			ClientIP:   sess.clientIP,
			Action:     "DELETE",
			TargetPath: sess.shareName + ":" + relPath,
			Detail:     map[string]interface{}{"type": typ, "via": "cleanup"},
		})
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.CloseResp{
		BaseResp: protocol.BaseResp{Code: delCode, Message: msg},
	})
}

func (s *Server) handleRead(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	hid, offset, length, err := protocol.DecodeReadReq(f.Payload)
	if err != nil {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeReadResp(protocol.ErrInvalidArg, nil, err.Error()))
	}
	if _, _, aCode := s.aclCache.CheckAccess(sess.userID, sess.shareID, false); aCode != protocol.ErrOK {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeReadResp(aCode, nil, "read access denied"))
	}
	if length > protocol.MaxPayloadSize-64 {
		length = protocol.MaxPayloadSize - 64
	}
	entry, ok := s.handleTable.Get(hid)
	if !ok || entry.SessionID != sess.sessionID {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeReadResp(protocol.ErrHandleRevoked, nil, "handle closed or revoked"))
	}
	oh, hOK := entry.AcquireHandle()
	if !hOK {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeReadResp(protocol.ErrHandleRevoked, nil, "handle closed or revoked"))
	}

	var buf []byte
	var pooled *[]byte
	if int(length) <= int(protocol.MaxChunkSize) {
		pooled = readBufPool.Get().(*[]byte)
		buf = *pooled
		defer readBufPool.Put(pooled)
	} else {
		buf = make([]byte, readFramePrefixBytes+int(length))
	}

	n, rCode := winfs.ReadAt(oh, buf[readFramePrefixBytes:readFramePrefixBytes+int(length)], offset)
	entry.ReleaseHandle()
	if rCode != protocol.ErrOK {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeReadResp(rCode, nil, "read failed"))
	}
	return protocol.WriteReadOKFrame(stream, f.ReqID, buf, n)
}

func (s *Server) handleWrite(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	hid, offset, data, err := protocol.DecodeWriteReq(f.Payload)
	if err != nil {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeWriteResp(protocol.ErrInvalidArg, 0, err.Error()))
	}
	if _, _, aCode := s.aclCache.CheckAccess(sess.userID, sess.shareID, true); aCode != protocol.ErrOK {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeWriteResp(aCode, 0, "write access denied"))
	}
	entry, ok := s.handleTable.Get(hid)
	if !ok || entry.SessionID != sess.sessionID {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeWriteResp(protocol.ErrHandleRevoked, 0, "handle closed or revoked"))
	}
	oh, hOK := entry.AcquireHandle()
	if !hOK {
		return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeWriteResp(protocol.ErrHandleRevoked, 0, "handle closed or revoked"))
	}

	written, wCode := winfs.WriteAt(oh, data, offset)
	entry.ReleaseHandle()
	return protocol.WriteFrame(stream, f.OpCode, f.ReqID, protocol.EncodeWriteResp(wCode, written, ""))
}

func (s *Server) handleFlush(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.FlushReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.FlushResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	if _, _, aCode := s.aclCache.CheckAccess(sess.userID, sess.shareID, false); aCode != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.FlushResp{
			BaseResp: protocol.BaseResp{Code: aCode},
		})
	}
	entry, ok := s.handleTable.Get(req.HandleID)
	if !ok || entry.SessionID != sess.sessionID {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.FlushResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrHandleRevoked},
		})
	}
	oh, hOK := entry.AcquireHandle()
	if !hOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.FlushResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrHandleRevoked},
		})
	}
	code := winfs.Flush(oh)
	entry.ReleaseHandle()
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.FlushResp{
		BaseResp: protocol.BaseResp{Code: code},
	})
}

func (s *Server) handleTruncate(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.TruncateReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.TruncateResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.TruncateResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}

	if req.HandleID != 0 {
		if entry, ok := s.handleTable.Get(req.HandleID); ok && entry.SessionID == sess.sessionID {
			if oh, hOK := entry.AcquireHandle(); hOK {
				tCode := winfs.TruncateHandle(oh, req.Size)
				entry.ReleaseHandle()
				return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.TruncateResp{
					BaseResp: protocol.BaseResp{Code: tCode},
				})
			}
		}
	}

	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.TruncateResp{
			BaseResp: protocol.BaseResp{Code: pCode},
		})
	}
	tCode := winfs.TruncatePath(fullPath, req.Size)
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.TruncateResp{
		BaseResp: protocol.BaseResp{Code: tCode},
	})
}

func (s *Server) handleRename(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.RenameReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.RenameResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.RenameResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}
	oldFull, c1 := winfs.ResolveSafePath(sh.HostPath, req.OldPath)
	newFull, c2 := winfs.ResolveSafePath(sh.HostPath, req.NewPath)
	if c1 != protocol.ErrOK || c2 != protocol.ErrOK || oldFull == sh.HostPath || newFull == sh.HostPath {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.RenameResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied},
		})
	}

	rCode := winfs.RenameAtomic(oldFull, newFull, req.ReplaceExisting)
	if rCode == protocol.ErrSharingViolation {
		_ = s.emitLockConflict(sess, sh.ID, sh.Name, req.OldPath, oldFull)
	}
	if rCode == protocol.ErrOK {
		if req.HandleID != 0 {
			s.handleTable.UpdatePath(req.HandleID, sess.sessionID, req.NewPath, newFull)
		}
		uid := sess.userID
		s.store.EnqueueAudit(db.AuditEvent{
			UserID:     &uid,
			Username:   sess.username,
			ClientIP:   sess.clientIP,
			Action:     "RENAME",
			TargetPath: sess.shareName + ":" + req.OldPath,
			Detail:     map[string]interface{}{"new_path": req.NewPath},
		})
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.RenameResp{
		BaseResp: protocol.BaseResp{Code: rCode},
	})
}

func (s *Server) handleUnlink(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.UnlinkReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.UnlinkResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.UnlinkResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}
	fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath)
	if pCode != protocol.ErrOK || fullPath == sh.HostPath {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.UnlinkResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied},
		})
	}

	uCode := winfs.Unlink(fullPath)
	if uCode == protocol.ErrSharingViolation {
		_ = s.emitLockConflict(sess, sh.ID, sh.Name, req.RelPath, fullPath)
	}
	if uCode == protocol.ErrOK {
		uid := sess.userID
		s.store.EnqueueAudit(db.AuditEvent{
			UserID:     &uid,
			Username:   sess.username,
			ClientIP:   sess.clientIP,
			Action:     "DELETE",
			TargetPath: sess.shareName + ":" + req.RelPath,
			Detail:     map[string]interface{}{"type": "file"},
		})
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.UnlinkResp{
		BaseResp: protocol.BaseResp{Code: uCode},
	})
}

func (s *Server) handleSetTimes(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.SetTimesReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetTimesResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetTimesResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}

	var fullPath string
	if req.RelPath != "" {
		var pCode protocol.ErrCode
		fullPath, pCode = winfs.ResolveSafePath(sh.HostPath, req.RelPath)
		if pCode != protocol.ErrOK {
			return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetTimesResp{
				BaseResp: protocol.BaseResp{Code: pCode},
			})
		}
	}

	if req.HandleID != 0 {
		if entry, ok := s.handleTable.Get(req.HandleID); ok && entry.SessionID == sess.sessionID {
			if oh, hOK := entry.AcquireHandle(); hOK {
				if fullPath == "" {
					fullPath = entry.FullPath
				}
				stCode := winfs.SetBasicInfoByHandle(fullPath, oh, req.CreationTimeNs, req.AccessTimeNs, req.ModifyTimeNs, req.ChangeTimeNs, req.PreserveTimeMask, req.Attributes, req.SetAttributes)
				var respAttr *protocol.AttrEntry
				if stCode == protocol.ErrOK && req.ReturnAttr {
					if a, gCode := winfs.GetAttrByHandle(oh, filepath.Base(fullPath)); gCode == protocol.ErrOK {
						respAttr = &a
					}
				}
				entry.ReleaseHandle()
				return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetTimesResp{
					BaseResp: protocol.BaseResp{Code: stCode},
					Attr:     respAttr,
				})
			}
		}
	}

	stCode := winfs.SetBasicInfoByHandle(fullPath, 0, req.CreationTimeNs, req.AccessTimeNs, req.ModifyTimeNs, req.ChangeTimeNs, req.PreserveTimeMask, req.Attributes, req.SetAttributes)
	var respAttr *protocol.AttrEntry
	if stCode == protocol.ErrOK && req.ReturnAttr && fullPath != "" {
		if a, gCode := winfs.GetAttr(fullPath); gCode == protocol.ErrOK {
			respAttr = &a
		}
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetTimesResp{
		BaseResp: protocol.BaseResp{Code: stCode},
		Attr:     respAttr,
	})
}

func (s *Server) handleSetDelete(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	var req protocol.SetDeleteReq
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg},
		})
	}
	sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, true)
	if code != protocol.ErrOK {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
			BaseResp: protocol.BaseResp{Code: code},
		})
	}

	var entry *handle.Entry
	var fullPath string
	relPath := req.RelPath
	if req.HandleID != 0 {
		if e, ok := s.handleTable.Get(req.HandleID); ok && e.SessionID == sess.sessionID {
			entry = e
			fullPath = e.FullPath
			if relPath == "" {
				relPath = e.RelPath
			}
		}
	}
	if fullPath == "" {
		var pCode protocol.ErrCode
		fullPath, pCode = winfs.ResolveSafePath(sh.HostPath, relPath)
		if pCode != protocol.ErrOK {
			return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
				BaseResp: protocol.BaseResp{Code: pCode},
			})
		}
	}
	if strings.EqualFold(filepath.Clean(fullPath), filepath.Clean(sh.HostPath)) {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied, Message: "cannot delete share root"},
		})
	}

	if req.CheckOnly {
		attr, aCode := winfs.GetAttr(fullPath)
		if aCode != protocol.ErrOK {
			return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
				BaseResp: protocol.BaseResp{Code: aCode},
			})
		}
		if !attr.IsDir && (attr.Attributes&protocol.FileAttrReadonly) != 0 {
			return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
				BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied, Message: "file is read-only"},
			})
		}
		if attr.IsDir {
			empty, eCode := winfs.IsDirEmpty(fullPath)
			if eCode != protocol.ErrOK {
				return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
					BaseResp: protocol.BaseResp{Code: eCode},
				})
			}
			if !empty {
				return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
					BaseResp: protocol.BaseResp{Code: protocol.ErrDirNotEmpty},
				})
			}
		}
		if holder, _ := s.handleTable.FindConflictingHandle(sh.ID, relPath, sess.sessionID); holder != nil && (holder.ShareMode&protocol.ShareDelete) == 0 {
			msg := s.emitLockConflict(sess, sh.ID, sh.Name, relPath, fullPath)
			return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
				BaseResp: protocol.BaseResp{Code: protocol.ErrSharingViolation, Message: msg},
			})
		}
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrOK},
		})
	}

	var sdCode protocol.ErrCode = protocol.ErrInvalidHandle
	if entry != nil {
		if oh, hOK := entry.AcquireHandle(); hOK {
			sdCode = winfs.SetDeleteDispositionByHandle(oh, req.DeleteFile)
			entry.ReleaseHandle()
		}
	}
	var msg string
	if sdCode == protocol.ErrSharingViolation {
		msg = s.emitLockConflict(sess, sh.ID, sh.Name, relPath, fullPath)
	}
	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.SetDeleteResp{
		BaseResp: protocol.BaseResp{Code: sdCode, Message: msg},
	})
}

// emitLockConflict resolves holder/local process and pushes debounced 0xF1 notifications to requester, holder, and local WS hub.
// Debounce runs BEFORE Restart Manager inspection and local inspection runs asynchronously so RPC hot path never stalls.
func (s *Server) emitLockConflict(sess *authSession, shareID int64, shareName, relPath, fullPath string) string {
	holderView, holderNotify := s.handleTable.FindConflictingHandle(shareID, relPath, sess.sessionID)
	var msg string
	if holderView != nil {
		msg = fmt.Sprintf("locked by %s (%s)", holderView.Username, holderView.ClientHostname)
	} else {
		msg = "locked by host process"
	}

	if s.notifyHub != nil && !s.notifyHub.ShouldNotify(shareID, relPath, sess.sessionID) {
		return msg
	}

	ev := protocol.LockConflictNotifyPush{
		ShareName:     shareName,
		RelPath:       relPath,
		RequesterUser: sess.username,
		RequesterIP:   sess.clientIP,
		RequesterHost: sess.clientHostname,
		Timestamp:     time.Now().UnixMilli(),
	}

	if holderView != nil {
		ev.ConflictType = "NETWORK"
		ev.HandleID = holderView.HandleID
		ev.HolderUser = holderView.Username
		ev.HolderIP = holderView.ClientIP
		ev.HolderHost = holderView.ClientHostname
		if sess.notifyPush != nil {
			sess.notifyPush(ev)
		}
		if holderNotify != nil && holderView.SessionID != sess.sessionID {
			holderNotify(ev)
		}
		if s.notifyHub != nil {
			go s.notifyHub.Broadcast(ev)
		}
		return msg
	}

	// Host process lock: inspect via Restart Manager asynchronously so Open/Rename/Unlink never stalls waiting on RmGetList.
	notifyRequester := sess.notifyPush
	hub := s.notifyHub
	go func() {
		ev.ConflictType = "LOCAL_HOST"
		if procs, qErr := winfs.QueryLockingProcesses(fullPath); qErr == nil && len(procs) > 0 {
			ev.LocalProcessName = procs[0].AppName
			ev.LocalPID = procs[0].PID
		} else {
			ev.LocalProcessName = "Host Process"
		}
		if notifyRequester != nil {
			notifyRequester(ev)
		}
		if hub != nil {
			hub.Broadcast(ev)
		}
	}()
	return msg
}

func (s *Server) handleListLocks(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	if !s.aclCache.IsEnabledAdmin(sess.userID) {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ListLocksResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied, Message: "admin role required"},
		})
	}
	var req protocol.ListLocksReq
	if len(f.Payload) > 0 {
		_ = json.Unmarshal(f.Payload, &req)
	}

	var views []handle.EntryView
	if strings.TrimSpace(req.RelPath) == "" {
		views = s.handleTable.List("")
	} else {
		views = s.handleTable.ListByShareAndPath(sess.shareID, req.RelPath)
	}

	handles := make([]protocol.LockHandleInfo, 0, len(views))
	for _, v := range views {
		handles = append(handles, protocol.LockHandleInfo{
			HandleID:       v.HandleID,
			SessionID:      v.SessionID,
			Username:       v.Username,
			ClientIP:       v.ClientIP,
			ClientHostname: v.ClientHostname,
			ShareName:      v.ShareName,
			RelPath:        v.RelPath,
			AccessMode:     v.AccessMode,
			OpenedAtUnix:   v.OpenedAt.Unix(),
			DurationSec:    v.DurationSec,
		})
	}

	var hostLocks []protocol.HostLockInfo
	if strings.TrimSpace(req.RelPath) != "" {
		if sh, _, code := s.aclCache.CheckAccess(sess.userID, sess.shareID, false); code == protocol.ErrOK {
			if fullPath, pCode := winfs.ResolveSafePath(sh.HostPath, req.RelPath); pCode == protocol.ErrOK {
				if procs, qErr := winfs.QueryLockingProcesses(fullPath); qErr == nil {
					for _, p := range procs {
						hostLocks = append(hostLocks, protocol.HostLockInfo{
							PID:         p.PID,
							AppName:     p.AppName,
							ServiceName: p.ServiceName,
							AppType:     p.AppType,
						})
					}
				}
			}
		}
	}

	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ListLocksResp{
		BaseResp:  protocol.BaseResp{Code: protocol.ErrOK},
		Handles:   handles,
		HostLocks: hostLocks,
	})
}

func (s *Server) handleForceUnlock(sess *authSession, stream net.Conn, f *protocol.Frame) error {
	if !s.aclCache.IsEnabledAdmin(sess.userID) {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ForceUnlockResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrPermissionDenied, Message: "admin role required"},
		})
	}
	var req protocol.ForceUnlockReq
	if err := json.Unmarshal(f.Payload, &req); err != nil || req.HandleID == 0 {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ForceUnlockResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrInvalidArg, Message: "invalid handle_id"},
		})
	}

	evicted, ok := s.handleTable.ForceUnlock(req.HandleID)
	if !ok {
		return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ForceUnlockResp{
			BaseResp: protocol.BaseResp{Code: protocol.ErrNotFound, Message: "handle already closed"},
		})
	}

	uid := sess.userID
	s.store.EnqueueAudit(db.AuditEvent{
		UserID:     &uid,
		Username:   sess.username,
		ClientIP:   sess.clientIP,
		Action:     "FORCE_UNLOCK",
		TargetPath: evicted.ShareName + ":" + evicted.RelPath,
		Detail: map[string]interface{}{
			"source":          "client_admin_rpc",
			"handle_id":       evicted.HandleID,
			"target_user":     evicted.Username,
			"target_ip":       evicted.ClientIP,
			"target_hostname": evicted.ClientHostname,
		},
	})

	return protocol.WriteJSONFrame(stream, f.OpCode, f.ReqID, protocol.ForceUnlockResp{
		BaseResp:   protocol.BaseResp{Code: protocol.ErrOK},
		RelPath:    evicted.RelPath,
		TargetUser: evicted.Username,
	})
}

func formatClientIPForDisplay(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip != nil && ip.IsLoopback() {
		return "127.0.0.1"
	}
	return remoteAddr
}

func formatClientHostForDisplay(hostname, remoteAddr string) string {
	hostname = strings.TrimSpace(hostname)
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip != nil && ip.IsLoopback() {
		if hostname == "" {
			return "宿主机"
		}
		return hostname + " (宿主机)"
	}
	return hostname
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
