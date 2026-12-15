package notify

import (
	"testing"
	"time"
)

func TestDebouncerTTL(t *testing.T) {
	d := NewDebouncer(5 * time.Second)
	t0 := time.Now()

	if !d.allowAt(1, "/docs/test.xlsx", "sess-b", t0) {
		t.Fatal("first notification should be allowed")
	}
	// Duplicate retry within 5s must be suppressed
	if d.allowAt(1, `\docs\test.xlsx`, "sess-b", t0.Add(2*time.Second)) {
		t.Fatal("duplicate conflict within 5s TTL should be suppressed")
	}
	// Different requester should not be suppressed
	if !d.allowAt(1, "/docs/test.xlsx", "sess-c", t0.Add(2*time.Second)) {
		t.Fatal("different requester session should be allowed")
	}
	// After 5s TTL expires, same requester is allowed again
	if !d.allowAt(1, "/docs/test.xlsx", "sess-b", t0.Add(6*time.Second)) {
		t.Fatal("notification after 5s TTL should be allowed")
	}
}
