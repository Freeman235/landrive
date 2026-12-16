package applog

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Level string

const (
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

type Entry struct {
	ID        uint64 `json:"id"`
	Timestamp string `json:"timestamp"`
	UnixMs    int64  `json:"unix_ms"`
	Level     Level  `json:"level"`
	Source    string `json:"source"`
	DriveID   string `json:"drive_id,omitempty"`
	Message   string `json:"message"`
}

type Subscriber func(Entry)

// Store keeps an in-memory ring buffer of structured runtime logs for the client Log module.
type Store struct {
	mu      sync.RWMutex
	entries []Entry
	max     int
	nextID  atomic.Uint64

	subMu sync.RWMutex
	subs  map[uint64]Subscriber
	subID atomic.Uint64
}

var Default = NewStore(2000)

func NewStore(maxEntries int) *Store {
	if maxEntries <= 0 {
		maxEntries = 2000
	}
	return &Store{
		entries: make([]Entry, 0, 256),
		max:     maxEntries,
		subs:    make(map[uint64]Subscriber),
	}
}

func (s *Store) Add(level Level, source, driveID, format string, args ...interface{}) Entry {
	msg := format
	if len(args) > 0 {
		msg = fmt.Sprintf(format, args...)
	}
	now := time.Now()
	e := Entry{
		ID:        s.nextID.Add(1),
		Timestamp: now.Format("15:04:05"),
		UnixMs:    now.UnixMilli(),
		Level:     level,
		Source:    source,
		DriveID:   driveID,
		Message:   msg,
	}

	s.mu.Lock()
	s.entries = append(s.entries, e)
	if len(s.entries) > s.max {
		s.entries = append([]Entry(nil), s.entries[len(s.entries)-s.max:]...)
	}
	s.mu.Unlock()

	log.Printf("[%s][%s] %s", level, source, msg)

	s.subMu.RLock()
	subs := make([]Subscriber, 0, len(s.subs))
	for _, fn := range s.subs {
		subs = append(subs, fn)
	}
	s.subMu.RUnlock()
	for _, fn := range subs {
		fn(e)
	}
	return e
}

func (s *Store) Subscribe(fn Subscriber) func() {
	id := s.subID.Add(1)
	s.subMu.Lock()
	s.subs[id] = fn
	s.subMu.Unlock()
	return func() {
		s.subMu.Lock()
		delete(s.subs, id)
		s.subMu.Unlock()
	}
}

func (s *Store) List(levelFilter, driveID, query string) []Entry {
	lf := strings.ToUpper(strings.TrimSpace(levelFilter))
	df := strings.TrimSpace(driveID)
	q := strings.ToLower(strings.TrimSpace(query))

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Entry, 0, len(s.entries))
	for i := len(s.entries) - 1; i >= 0; i-- {
		e := s.entries[i]
		if lf != "" && lf != "ALL" && string(e.Level) != lf {
			continue
		}
		if df != "" && e.DriveID != df {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(e.Message), q) &&
				!strings.Contains(strings.ToLower(e.Source), q) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

func (s *Store) Clear() {
	s.mu.Lock()
	s.entries = s.entries[:0]
	s.mu.Unlock()
}

func (s *Store) ExportText() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var b strings.Builder
	for _, e := range s.entries {
		ts := time.UnixMilli(e.UnixMs).Format("2006-01-02 15:04:05")
		fmt.Fprintf(&b, "%s [%s] [%s] %s\r\n", ts, e.Level, e.Source, e.Message)
	}
	return b.String()
}

func Info(source, driveID, format string, args ...interface{}) {
	Default.Add(LevelInfo, source, driveID, format, args...)
}

func Warn(source, driveID, format string, args ...interface{}) {
	Default.Add(LevelWarn, source, driveID, format, args...)
}

func Error(source, driveID, format string, args ...interface{}) {
	Default.Add(LevelError, source, driveID, format, args...)
}
