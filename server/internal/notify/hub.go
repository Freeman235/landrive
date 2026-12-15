package notify

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"landrive/shared/protocol"
)

const defaultDebounceTTL = 5 * time.Second

// Debouncer enforces the 5-second TTL per (ShareID, RelPath, RequesterSessionID) required by CR-01 section 3.2.
type Debouncer struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

func NewDebouncer(ttl time.Duration) *Debouncer {
	if ttl <= 0 {
		ttl = defaultDebounceTTL
	}
	return &Debouncer{
		ttl:  ttl,
		seen: make(map[string]time.Time),
	}
}

// Allow returns true at most once within ttl for the same shareID + relPath + requesterSessionID.
func (d *Debouncer) Allow(shareID int64, relPath, requesterSessionID string) bool {
	return d.allowAt(shareID, relPath, requesterSessionID, time.Now())
}

func (d *Debouncer) allowAt(shareID int64, relPath, requesterSessionID string, now time.Time) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	key := fmt.Sprintf("%d|%s|%s", shareID, norm, requesterSessionID)

	d.mu.Lock()
	defer d.mu.Unlock()

	if exp, ok := d.seen[key]; ok && now.Before(exp) {
		return false
	}
	d.seen[key] = now.Add(d.ttl)

	if len(d.seen) > 1024 {
		for k, v := range d.seen {
			if !now.Before(v) {
				delete(d.seen, k)
			}
		}
	}
	return true
}

// Hub broadcasts lock conflict notifications over local WebSocket (ws://127.0.0.1:8443/ws/notifications).
type Hub struct {
	debouncer *Debouncer
	upgrader  websocket.Upgrader

	mu      sync.RWMutex
	clients map[*wsClient]struct{}
}

type wsClient struct {
	conn *websocket.Conn
	send chan []byte
	once sync.Once
}

func (c *wsClient) close() {
	c.once.Do(func() {
		close(c.send)
		_ = c.conn.Close()
	})
}

func NewHub() *Hub {
	return &Hub{
		debouncer: NewDebouncer(defaultDebounceTTL),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 4096,
			CheckOrigin: func(r *http.Request) bool {
				return IsLoopbackAddr(r.RemoteAddr) || r.Host == "127.0.0.1:8443" || strings.HasPrefix(r.Host, "localhost:")
			},
		},
		clients: make(map[*wsClient]struct{}),
	}
}

func (h *Hub) ShouldNotify(shareID int64, relPath, requesterSessionID string) bool {
	return h.debouncer.Allow(shareID, relPath, requesterSessionID)
}

func (h *Hub) Broadcast(ev protocol.LockConflictNotifyPush) {
	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}

	h.mu.RLock()
	targets := make([]*wsClient, 0, len(h.clients))
	for c := range h.clients {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	for _, c := range targets {
		select {
		case c.send <- payload:
		default:
		}
	}
}

func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &wsClient{
		conn: conn,
		send: make(chan []byte, 64),
	}

	h.mu.Lock()
	h.clients[client] = struct{}{}
	h.mu.Unlock()

	go func() {
		defer func() {
			h.mu.Lock()
			delete(h.clients, client)
			h.mu.Unlock()
			client.close()
		}()
		for msg := range client.send {
			_ = client.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := client.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}()

	// Drain client pings/close frames
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			h.mu.Lock()
			delete(h.clients, client)
			h.mu.Unlock()
			client.close()
			return
		}
	}
}

func IsLoopbackAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}
