package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"landrive/shared/protocol"
)

// TOFUConfirmFunc prompts the user on first connection to approve the server's 100-year certificate SHA-256 fingerprint.
type TOFUConfirmFunc func(serverAddr, prettyFingerprint, rawHexFingerprint string) bool

// FingerprintMismatchFunc alerts the user when a previously trusted server presents a different certificate (MITM guard).
type FingerprintMismatchFunc func(serverAddr, expectedHex, actualPretty string)

// RevokeHandler notifies VFS that an administrator forcibly unlocked HandleID.
type RevokeHandler func(handleID uint64, relPath, reason string)

// LockConflictHandler notifies UI when a file lock conflict occurs (0xF1).
type LockConflictHandler func(ev protocol.LockConflictNotifyPush)

// DisconnectHandler notifies MountManager when the underlying TLS/yamux session drops.
type DisconnectHandler func(err error)

type DialOptions struct {
	ServerAddr        string
	Username          string
	Password          string
	ShareName         string
	TrustedFP         string
	OnTOFUConfirm     TOFUConfirmFunc
	OnFPMismatch      FingerprintMismatchFunc
	OnSaveTrustedFP   func(rawHex string) error
	OnHandleRevoked   RevokeHandler
	OnLockConflict    LockConflictHandler
	OnDisconnected    DisconnectHandler
}

// Session manages a single TLS 1.3 connection multiplexed with yamux and a high-throughput stream pool.
type Session struct {
	opts           DialOptions
	rawConn        net.Conn
	ymSess         *yamux.Session
	reqSeq         atomic.Uint32
	streamPool     chan net.Conn
	closed         atomic.Bool
	closeOnce      sync.Once
	disconnectOnce sync.Once
	stopCh         chan struct{}

	SessionID         string
	Role              string
	AccessLevel       string
	ServerCaps        uint32
	FingerprintPretty string
	FingerprintHex    string
}

// HasCap reports whether the server advertised the given capability bit during AuthResp.
func (s *Session) HasCap(capBit uint32) bool {
	return s != nil && (s.ServerCaps&capBit) != 0
}

var (
	ErrUntrustedCert       = errors.New("transport: user rejected server certificate fingerprint")
	ErrFingerprintMismatch = errors.New("transport: server certificate fingerprint mismatch (possible MITM)")
	ErrSessionClosed       = errors.New("transport: session closed")
)

// Dial connects to the LanDrive server using Go 1.20's built-in TLS 1.3 stack + TOFU verification + yamux.
func Dial(opts DialOptions) (*Session, error) {
	var verifiedHex, verifiedPretty string

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12, // Go 1.20 negotiates TLS 1.3 first automatically
		// SPEC 4.2: skip OS CA store & IP SAN validation so LAN IP changes & Win7 work seamlessly,
		// while enforcing cryptographic SHA-256 TOFU pinning in VerifyPeerCertificate.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented empty TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			gotHex := hex.EncodeToString(sum[:])
			gotPretty := formatColonHex(gotHex)

			expected := normalizeHex(opts.TrustedFP)
			if expected == "" {
				if opts.OnTOFUConfirm == nil || !opts.OnTOFUConfirm(opts.ServerAddr, gotPretty, gotHex) {
					return ErrUntrustedCert
				}
				if opts.OnSaveTrustedFP != nil {
					_ = opts.OnSaveTrustedFP(gotHex)
				}
			} else if !strings.EqualFold(expected, gotHex) {
				if opts.OnFPMismatch != nil {
					opts.OnFPMismatch(opts.ServerAddr, formatColonHex(expected), gotPretty)
				}
				return fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expected, gotHex)
			}

			verifiedHex = gotHex
			verifiedPretty = gotPretty
			return nil
		},
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	tlsConn, err := tls.DialWithDialer(dialer, "tcp", opts.ServerAddr, tlsCfg)
	if err != nil {
		return nil, err
	}

	ymCfg := yamux.DefaultConfig()
	ymCfg.MaxStreamWindowSize = 16 * 1024 * 1024
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 15 * time.Second
	ymCfg.LogOutput = io.Discard

	ymSess, err := yamux.Client(tlsConn, ymCfg)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	s := &Session{
		opts:              opts,
		rawConn:           tlsConn,
		ymSess:            ymSess,
		streamPool:        make(chan net.Conn, 16),
		stopCh:            make(chan struct{}),
		FingerprintHex:    verifiedHex,
		FingerprintPretty: verifiedPretty,
	}

	hostname, _ := os.Hostname()
	var authResp protocol.AuthResp
	err = s.CallJSON(protocol.OpAuth, protocol.AuthReq{
		Username:       opts.Username,
		Password:       opts.Password,
		ClientHostname: hostname,
		ShareName:      opts.ShareName,
	}, &authResp)
	if err != nil {
		s.Close()
		return nil, err
	}
	if authResp.Code != protocol.ErrOK {
		s.Close()
		return nil, fmt.Errorf("auth rejected (code=%d): %s", authResp.Code, authResp.Message)
	}

	s.SessionID = authResp.SessionID
	s.Role = authResp.Role
	s.AccessLevel = authResp.AccessLevel
	s.ServerCaps = authResp.ServerCaps

	go s.acceptPushLoop()
	go s.heartbeatLoop()
	return s, nil
}

func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.stopCh)
		for {
			select {
			case st := <-s.streamPool:
				_ = st.Close()
			default:
				_ = s.ymSess.Close()
				_ = s.rawConn.Close()
				return
			}
		}
	})
}

func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

func (s *Session) triggerDisconnect(err error) {
	wasClosed := s.closed.Load()
	s.Close()
	if !wasClosed && s.opts.OnDisconnected != nil {
		s.disconnectOnce.Do(func() {
			go s.opts.OnDisconnected(err)
		})
	}
}

func (s *Session) acquireStream() (net.Conn, bool, error) {
	if s.closed.Load() {
		return nil, false, ErrSessionClosed
	}
	select {
	case st := <-s.streamPool:
		return st, true, nil
	default:
		st, err := s.ymSess.OpenStream()
		return st, false, err
	}
}

func (s *Session) releaseStream(st net.Conn, broken bool) {
	if broken || s.closed.Load() {
		_ = st.Close()
		return
	}
	select {
	case s.streamPool <- st:
	default:
		_ = st.Close()
	}
}

// CallRaw sends one binary frame and receives one matching response frame over a pooled yamux stream.
// If a pooled stream was closed by the server while idle, CallRaw transparently retries once on a fresh stream.
func (s *Session) CallRaw(op protocol.OpCode, payload []byte) (*protocol.Frame, error) {
	doRoundTrip := func(st net.Conn) (*protocol.Frame, error) {
		reqID := s.reqSeq.Add(1)
		_ = st.SetDeadline(time.Now().Add(30 * time.Second))
		if err := protocol.WriteFrame(st, op, reqID, payload); err != nil {
			s.releaseStream(st, true)
			return nil, err
		}
		resp, err := protocol.ReadFrame(st)
		_ = st.SetDeadline(time.Time{})
		if err != nil {
			s.releaseStream(st, true)
			return nil, err
		}
		s.releaseStream(st, false)
		return resp, nil
	}

	st, reused, err := s.acquireStream()
	if err != nil {
		if s.ymSess != nil && s.ymSess.IsClosed() {
			s.triggerDisconnect(err)
		}
		return nil, err
	}

	resp, err := doRoundTrip(st)
	if err != nil && reused && !s.closed.Load() && s.ymSess != nil && !s.ymSess.IsClosed() {
		// Retry once on a brand-new stream in case the pooled stream went stale while idle.
		if freshSt, oErr := s.ymSess.OpenStream(); oErr == nil {
			resp, err = doRoundTrip(freshSt)
		}
	}
	if err != nil && s.ymSess != nil && s.ymSess.IsClosed() {
		s.triggerDisconnect(err)
	}
	return resp, err
}

// CallJSON marshals req, executes CallRaw, and unmarshals the JSON response into respOut.
func (s *Session) CallJSON(op protocol.OpCode, req interface{}, respOut interface{}) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	frame, err := s.CallRaw(op, payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(frame.Payload, respOut)
}

// ReadAt streams arbitrary-length reads in 1 MiB frames with zero file-size limit (SPEC 1.5 & 6.2).
func (s *Session) ReadAt(handleID uint64, buf []byte, offset int64) (int, protocol.ErrCode, error) {
	totalRead := 0
	for totalRead < len(buf) {
		rem := len(buf) - totalRead
		chunk := int(protocol.MaxChunkSize)
		if rem < chunk {
			chunk = rem
		}
		frame, err := s.CallRaw(protocol.OpRead, protocol.EncodeReadReq(handleID, offset+int64(totalRead), uint32(chunk)))
		if err != nil {
			return totalRead, protocol.ErrIO, err
		}
		code, data, _, err := protocol.DecodeReadResp(frame.Payload)
		if err != nil {
			return totalRead, protocol.ErrIO, err
		}
		if code != protocol.ErrOK {
			return totalRead, code, nil
		}
		copy(buf[totalRead:], data)
		totalRead += len(data)
		if len(data) < chunk {
			break // Reached EOF
		}
	}
	return totalRead, protocol.ErrOK, nil
}

// WriteAt streams arbitrary-length writes in 1 MiB frames with zero file-size limit (SPEC 1.5 & 6.2).
func (s *Session) WriteAt(handleID uint64, data []byte, offset int64) (int, protocol.ErrCode, error) {
	totalWritten := 0
	for totalWritten < len(data) {
		rem := len(data) - totalWritten
		chunk := int(protocol.MaxChunkSize)
		if rem < chunk {
			chunk = rem
		}
		slice := data[totalWritten : totalWritten+chunk]
		frame, err := s.CallRaw(protocol.OpWrite, protocol.EncodeWriteReq(handleID, offset+int64(totalWritten), slice))
		if err != nil {
			return totalWritten, protocol.ErrIO, err
		}
		code, written, _, err := protocol.DecodeWriteResp(frame.Payload)
		if err != nil {
			return totalWritten, protocol.ErrIO, err
		}
		if code != protocol.ErrOK {
			return totalWritten, code, nil
		}
		totalWritten += int(written)
		if int(written) < chunk {
			break
		}
	}
	return totalWritten, protocol.ErrOK, nil
}

// heartbeatLoop sends OP_HEARTBEAT every 10 seconds as required by SPEC section 5.2 & 6.2.
func (s *Session) heartbeatLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			var resp protocol.HeartbeatResp
			err := s.CallJSON(protocol.OpHeartbeat, protocol.HeartbeatReq{
				ClientTimeUnixMs: time.Now().UnixMilli(),
			}, &resp)
			if err != nil {
				s.triggerDisconnect(err)
				return
			}
		}
	}
}

// ListLocks queries open network handles and local host locks (admin role only, OpCode 0x30).
func (s *Session) ListLocks(relPath string) (*protocol.ListLocksResp, error) {
	var resp protocol.ListLocksResp
	if err := s.CallJSON(protocol.OpListLocks, protocol.ListLocksReq{RelPath: relPath}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ForceUnlock revokes an active network handle on the server (admin role only, OpCode 0x31).
func (s *Session) ForceUnlock(handleID uint64) (*protocol.ForceUnlockResp, error) {
	var resp protocol.ForceUnlockResp
	if err := s.CallJSON(protocol.OpForceUnlock, protocol.ForceUnlockReq{HandleID: handleID}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// acceptPushLoop receives server-pushed OP_HANDLE_REVOKED (0xF0) and OP_LOCK_CONFLICT_NOTIFY (0xF1) streams.
func (s *Session) acceptPushLoop() {
	for {
		stream, err := s.ymSess.AcceptStream()
		if err != nil {
			s.triggerDisconnect(err)
			return
		}
		go func(st net.Conn) {
			defer st.Close()
			frame, err := protocol.ReadFrame(st)
			if err != nil {
				return
			}
			switch frame.OpCode {
			case protocol.OpHandleRevoked:
				if s.opts.OnHandleRevoked != nil {
					var push protocol.HandleRevokedPush
					if json.Unmarshal(frame.Payload, &push) == nil {
						s.opts.OnHandleRevoked(push.HandleID, push.RelPath, push.Reason)
					}
				}
			case protocol.OpLockConflictNotify:
				if s.opts.OnLockConflict != nil {
					var push protocol.LockConflictNotifyPush
					if json.Unmarshal(frame.Payload, &push) == nil {
						s.opts.OnLockConflict(push)
					}
				}
			}
		}(stream)
	}
}

func normalizeHex(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}

func formatColonHex(raw string) string {
	upper := strings.ToUpper(raw)
	parts := make([]string, 0, len(upper)/2)
	for i := 0; i < len(upper); i += 2 {
		end := i + 2
		if end > len(upper) {
			end = len(upper)
		}
		parts = append(parts, upper[i:end])
	}
	return strings.Join(parts, ":")
}
