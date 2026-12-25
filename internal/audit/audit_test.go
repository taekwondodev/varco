package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditLoggerPermissionsTailAndResilience(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	logger := NewLogger(logPath)

	// Missing log returns empty slice without error.
	if events, err := logger.Tail(10); err != nil || len(events) != 0 {
		t.Fatalf("empty Tail() = %v, %v", events, err)
	}

	for i := range 5 {
		if err := logger.Record(Event{
			SessionID: "s1",
			Policy:    "default",
			Adapter:   "http",
			Route:     "demo",
			Method:    "GET",
			Target:    "example.com/item",
			Decision:  DecisionAllow,
			Status:    200 + i,
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	info, err := os.Stat(logPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log perms = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Append a corrupt line and verify Tail skips it cleanly.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for corrupt append: %v", err)
	}
	_, _ = f.WriteString("{not valid json\n")
	_ = f.Close()

	tail, err := logger.Tail(2)
	if err != nil {
		t.Fatalf("Tail(2): %v", err)
	}
	if len(tail) != 2 || tail[0].Status != 203 || tail[1].Status != 204 {
		t.Fatalf("unexpected tail: %+v", tail)
	}
}
