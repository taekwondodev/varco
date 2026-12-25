package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
)

func TestDaemonEndToEndControlAndDataPlane(t *testing.T) {
	const upstreamSecret = "secret-from-vault-xyz"
	var seenAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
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
		t.Fatalf("mkdir policies: %v", err)
	}
	polJSON := fmt.Sprintf(`{
		"name": "default",
		"env": {"API_KEY": "$VARCO_TOKEN", "API_URL": "$VARCO_URL/http/demo"},
		"routes": {
			"http/demo": {
				"target": "%s",
				"secret": "demo-key",
				"methods": ["GET"],
				"path_prefixes": ["/ping"]
			}
		}
	}`, upstream.URL)
	if err := os.WriteFile(filepath.Join(configDir, "policies", "default.json"), []byte(polJSON), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	d, err := Start(Config{
		StateDir:    stateDir,
		ConfigDir:   configDir,
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Verify admin socket is 0600.
	info, err := os.Stat(d.AdminSocket())
	if err != nil {
		t.Fatalf("stat admin socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("admin socket perms = %o, want 0600", perm)
	}

	client := NewClient(d.AdminSocket())
	ctx := context.Background()

	if err := client.SetSecret(ctx, "demo-key", upstreamSecret); err != nil {
		t.Fatalf("SetSecret failed: %v", err)
	}
	secrets, err := client.ListSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Name != "demo-key" {
		t.Fatalf("unexpected ListSecrets: %+v, err=%v", secrets, err)
	}

	created, err := client.CreateSession(ctx, "default", "30m", "test-run")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if created.Env["API_URL"] != d.DataURL()+"/http/demo" {
		t.Fatalf("unexpected API_URL: %q", created.Env["API_URL"])
	}

	// Call data plane using session token.
	req, _ := http.NewRequest(http.MethodGet, d.DataURL()+"/http/demo/ping", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("data plane request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || seenAuth != "Bearer "+upstreamSecret {
		t.Fatalf("unexpected data plane result: status=%d seenAuth=%q", resp.StatusCode, seenAuth)
	}

	// Revoke session and confirm immediate rejection.
	if err := client.RevokeSession(ctx, created.Info.ID); err != nil {
		t.Fatalf("RevokeSession failed: %v", err)
	}
	req, _ = http.NewRequest(http.MethodGet, d.DataURL()+"/http/demo/ping", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post-revoke request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", resp.StatusCode)
	}

	events, err := client.AuditTail(ctx, 10)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected >=2 audit events, got %+v err=%v", events, err)
	}

	shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := d.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if _, err := os.Stat(d.AdminSocket()); !os.IsNotExist(err) {
		t.Fatalf("expected admin socket removed on shutdown, got err=%v", err)
	}
}
