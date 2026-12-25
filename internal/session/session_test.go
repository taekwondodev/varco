package session

import (
	"strings"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
)

func testPolicy(t *testing.T, rpm int) *policy.Policy {
	t.Helper()
	raw := []byte(`{
		"name": "test",
		"default_ttl": "1h",
		"env": {
			"OPENAI_API_KEY": "$VARCO_TOKEN",
			"OPENAI_BASE_URL": "$VARCO_URL/llm/openai"
		},
		"routes": {
			"llm/openai": {
				"target": "https://api.openai.com/v1",
				"secret": "openai"
			}
		}
	}`)
	p, err := policy.Parse(raw)
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	p.RateLimitRPM = rpm
	return p
}

func TestSessionLifecycleRateLimitAndExpiry(t *testing.T) {
	mgr := NewManager()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	pol := testPolicy(t, 2)
	created, err := mgr.Create(pol, 10*time.Minute, "dev", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if !strings.HasPrefix(created.Token, TokenPrefix) {
		t.Fatalf("token missing prefix: %q", created.Token)
	}
	if created.Env["OPENAI_API_KEY"] != created.Token {
		t.Fatalf("env token mismatch: %q", created.Env["OPENAI_API_KEY"])
	}
	if created.Env["OPENAI_BASE_URL"] != "http://127.0.0.1:7420/llm/openai" {
		t.Fatalf("env base url mismatch: %q", created.Env["OPENAI_BASE_URL"])
	}

	// First two requests succeed within RPM=2; third is rate-limited.
	if _, reason, ok := mgr.Authenticate(created.Token); !ok || reason != "" {
		t.Fatalf("1st auth failed: %q", reason)
	}
	if _, reason, ok := mgr.Authenticate(created.Token); !ok || reason != "" {
		t.Fatalf("2nd auth failed: %q", reason)
	}
	if _, reason, ok := mgr.Authenticate(created.Token); ok || reason != "rate_limit_exceeded" {
		t.Fatalf("3rd auth expected rate_limit_exceeded, got ok=%v reason=%q", ok, reason)
	}

	// After 61s, window clears.
	now = now.Add(61 * time.Second)
	if _, reason, ok := mgr.Authenticate(created.Token); !ok || reason != "" {
		t.Fatalf("auth after window failed: %q", reason)
	}

	// After TTL, session expires.
	now = now.Add(15 * time.Minute)
	if _, reason, ok := mgr.Authenticate(created.Token); ok || reason != "session_expired" {
		t.Fatalf("expected session_expired, got ok=%v reason=%q", ok, reason)
	}
}

func TestSessionRevoke(t *testing.T) {
	mgr := NewManager()
	pol := testPolicy(t, 0)
	created, err := mgr.Create(pol, time.Hour, "test", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := mgr.Revoke(created.Info.ID); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if _, reason, ok := mgr.Authenticate(created.Token); ok || reason != "unknown_session" {
		t.Fatalf("expected unknown_session after revoke, got ok=%v reason=%q", ok, reason)
	}
}

func TestSessionAutoExpiresViaOneShotTimerWithoutPolling(t *testing.T) {
	mgr := NewManager()
	pol := testPolicy(t, 0)

	cleaned := make(chan struct{}, 1)
	created, err := mgr.Create(pol, 40*time.Millisecond, "ephemeral", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	mgr.AttachCleanup(created.Info.ID, "", func() {
		cleaned <- struct{}{}
	})

	select {
	case <-cleaned:
	case <-time.After(time.Second):
		t.Fatal("expected one-shot expiry timer to invoke cleanup without polling")
	}

	if _, reason, ok := mgr.Authenticate(created.Token); ok || reason != "unknown_session" {
		t.Fatalf("expected session removed after timer expiry, got ok=%v reason=%q", ok, reason)
	}
}
