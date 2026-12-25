package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/daemon"
	"github.com/taekwondodev/varco/internal/keychain"
)

func TestCLIExecInjectsSessionEnvAndRevokesOnExit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	dir, err := os.MkdirTemp("/tmp", "vrc-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	stateDir := filepath.Join(dir, "state")
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "policies"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	polJSON := fmt.Sprintf(`{
		"name": "default",
		"env": {"DEMO_TOKEN": "$VARCO_TOKEN"},
		"routes": {"http/demo": {"target": "%s", "secret": "k"}}
	}`, upstream.URL)
	if err := os.WriteFile(filepath.Join(configDir, "policies", "default.json"), []byte(polJSON), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	d, err := daemon.Start(daemon.Config{
		StateDir:    stateDir,
		ConfigDir:   configDir,
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	t.Setenv("VARCO_STATE_DIR", stateDir)
	t.Setenv("VARCO_CONFIG_DIR", configDir)

	// Run a shell command that asserts VARCO_TOKEN and DEMO_TOKEN are set and match.
	code := run([]string{"sh", "-c", `test -n "$VARCO_TOKEN" && test "$VARCO_TOKEN" = "$DEMO_TOKEN"`})
	if code != 0 {
		t.Fatalf("cli exec returned exit code %d, want 0", code)
	}

	// Session must be auto-revoked after child exits.
	client := daemon.NewClient(d.AdminSocket())
	sessions, err := client.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 active sessions after child exit, got %d", len(sessions))
	}

	// Detached session (-d) must stay alive after CLI returns until explicitly revoked.
	if code := run([]string{"-d", "-p", "default", "--ttl", "30m", "--label", "remote-box", "--json"}); code != 0 {
		t.Fatalf("detached session creation returned %d, want 0", code)
	}
	sessions, err = client.ListSessions(context.Background())
	if err != nil || len(sessions) != 1 || sessions[0].Label != "remote-box" {
		t.Fatalf("expected 1 detached session, got %+v err=%v", sessions, err)
	}
	if code := run([]string{"stop", sessions[0].ID}); code != 0 {
		t.Fatalf("varco stop returned %d, want 0", code)
	}
}
