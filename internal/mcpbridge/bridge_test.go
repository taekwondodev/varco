package mcpbridge

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

// TestHelperMCPServer runs as a fake stdio JSON-RPC MCP server when GO_WANT_MCP_HELPER=1.
func TestHelperMCPServer(t *testing.T) {
	if os.Getenv("GO_WANT_MCP_HELPER") == "crash" {
		_, _ = os.Stderr.WriteString("fatal: missing OAuth client config")
		os.Exit(2)
	}
	if os.Getenv("GO_WANT_MCP_HELPER") != "1" {
		return
	}
	secret := os.Getenv("FAKE_GOOGLE_SECRET")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"method":     req.Method,
				"has_secret": secret == "gws-host-only-secret",
			},
		}
		line, _ := json.Marshal(resp)
		_, _ = os.Stdout.Write(append(line, '\n'))
	}
	os.Exit(0)
}

func TestStdioBridgeRoundTripNotificationAndTeardown(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()
	if err := store.SetStatic("gws-secret", vault.NewSecret("gws-host-only-secret")); err != nil {
		t.Fatalf("set secret: %v", err)
	}

	mgr := NewManager(store)
	defer mgr.CloseAll()

	cfg := &policy.MCPStdio{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestHelperMCPServer"},
		EnvLiterals: map[string]string{
			"GO_WANT_MCP_HELPER": "1",
		},
		EnvSecrets: map[string]string{
			"FAKE_GOOGLE_SECRET": "gws-secret",
		},
		ParsedIdleTimeout: 30 * time.Second,
	}

	// 1. JSON-RPC call with string ID preserves original ID and proves host-side secret injection.
	req := httptest.NewRequest(http.MethodPost, "/mcp/google-workspace", strings.NewReader(`{"jsonrpc":"2.0","id":"req-42","method":"tools/list"}`))
	rec := httptest.NewRecorder()
	status := mgr.HandleHTTP(rec, req, "default", "google-workspace", cfg)
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, rec.Body.String())
	}
	var parsed struct {
		ID     string `json:"id"`
		Result struct {
			Method    string `json:"method"`
			HasSecret bool   `json:"has_secret"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if parsed.ID != "req-42" || parsed.Result.Method != "tools/list" || !parsed.Result.HasSecret {
		t.Fatalf("unexpected bridge response: %+v", parsed)
	}

	// 2. Notification without ID returns 202 Accepted.
	notif := httptest.NewRequest(http.MethodPost, "/mcp/google-workspace", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	nRec := httptest.NewRecorder()
	if st := mgr.HandleHTTP(nRec, notif, "default", "google-workspace", cfg); st != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", st)
	}

	// 3. DELETE terminates the worker cleanly.
	del := httptest.NewRequest(http.MethodDelete, "/mcp/google-workspace", nil)
	dRec := httptest.NewRecorder()
	if st := mgr.HandleHTTP(dRec, del, "default", "google-workspace", cfg); st != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", st)
	}

	// 4. Crashing worker surfaces bounded stderr tail in error response.
	crashCfg := &policy.MCPStdio{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestHelperMCPServer"},
		EnvLiterals: map[string]string{
			"GO_WANT_MCP_HELPER": "crash",
		},
		ParsedIdleTimeout: 30 * time.Second,
	}
	cReq := httptest.NewRequest(http.MethodPost, "/mcp/broken", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	cRec := httptest.NewRecorder()
	if st := mgr.HandleHTTP(cRec, cReq, "default", "broken", crashCfg); st != http.StatusBadGateway {
		t.Fatalf("crash status = %d, want 502", st)
	}
	if !strings.Contains(cRec.Body.String(), "fatal: missing OAuth client config") {
		t.Fatalf("expected stderr diagnostic in response body, got: %s", cRec.Body.String())
	}
}
