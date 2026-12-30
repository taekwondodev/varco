package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

func TestProxyInjectionScopeRedirectAndAuditRedaction(t *testing.T) {
	const realOpenAI = "sk-real-openai-key-never-in-logs"
	const realLinear = "lin_api_real_secret_value"

	var gotAuth string
	var gotUA string
	var gotVarcoHeader string
	var gotProxyAuth string
	var gotPath string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/redirect" {
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		gotVarcoHeader = r.Header.Get("X-Varco-Token")
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()
	if err := store.SetStatic("openai-api", vault.NewSecret(realOpenAI)); err != nil {
		t.Fatalf("set openai secret: %v", err)
	}
	if err := store.SetStatic("linear-token", vault.NewSecret(realLinear)); err != nil {
		t.Fatalf("set linear secret: %v", err)
	}

	polJSON := fmt.Sprintf(`{
		"name": "test",
		"routes": {
			"llm/openai": {
				"target": "%s/v1",
				"secret": "openai-api",
				"methods": ["POST", "GET"],
				"path_prefixes": ["/responses", "/redirect"]
			},
			"mcp/linear": {
				"target": "%s",
				"secret": "linear-token",
				"methods": ["POST"],
				"path_prefixes": ["/mcp"]
			}
		}
	}`, upstream.URL, upstream.URL)
	pol, err := policy.Parse([]byte(polJSON))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}

	sessMgr := session.NewManager()
	created, err := sessMgr.Create(pol, time.Hour, "test", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	auditLog := audit.NewLogger(auditPath)
	broker := httptest.NewServer(NewHandler(sessMgr, store, auditLog))
	defer broker.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Allowed LLM call injects real secret and preserves client User-Agent.
	req, _ := http.NewRequest(http.MethodPost, broker.URL+"/llm/openai/responses", strings.NewReader(`{"model":"gpt-5"}`))
	req.Header.Set("Authorization", "Bearer "+created.Token)
	req.Header.Set("X-Varco-Token", created.Token)
	req.Header.Set("User-Agent", "pi-client/1.11.0")
	// Origin-form routes ignore Proxy-Authorization and never forward it.
	req.Header.Set("Proxy-Authorization", "Basic dmFyY286bm90LWEtdG9rZW4=")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /llm/openai/responses: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer "+realOpenAI {
		t.Fatalf("upstream Authorization = %q, want real secret", gotAuth)
	}
	if gotUA != "pi-client/1.11.0" {
		t.Fatalf("upstream User-Agent = %q, want preserved client UA", gotUA)
	}
	if gotVarcoHeader != "" {
		t.Fatalf("X-Varco-Token leaked upstream: %q", gotVarcoHeader)
	}
	if gotProxyAuth != "" {
		t.Fatalf("Proxy-Authorization leaked upstream: %q", gotProxyAuth)
	}
	if gotPath != "/v1/responses" {
		t.Fatalf("upstream path = %q, want /v1/responses", gotPath)
	}

	// 2. Allowed MCP call injects Linear secret.
	req, _ = http.NewRequest(http.MethodPost, broker.URL+"/mcp/linear/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp/linear/mcp: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || gotAuth != "Bearer "+realLinear {
		t.Fatalf("mcp proxy failed: status=%d auth=%q", resp.StatusCode, gotAuth)
	}

	// 3. Disallowed path rejected (403).
	req, _ = http.NewRequest(http.MethodGet, broker.URL+"/llm/openai/models", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed path status = %d, want 403", resp.StatusCode)
	}

	// 4. Encoded traversal rejected (400).
	req, _ = http.NewRequest(http.MethodGet, broker.URL+"/llm/openai/responses/%2e%2e/models", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400", resp.StatusCode)
	}

	// 5. Disallowed method rejected (405).
	req, _ = http.NewRequest(http.MethodDelete, broker.URL+"/llm/openai/responses", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("disallowed method status = %d, want 405", resp.StatusCode)
	}

	// 6. Upstream 302 redirect is returned verbatim (not followed by broker).
	req, _ = http.NewRequest(http.MethodGet, broker.URL+"/llm/openai/redirect", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://evil.example.com/steal" {
		t.Fatalf("redirect handling failed: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 7. Revoked session rejected immediately (401).
	_ = sessMgr.Revoke(created.Info.ID)
	req, _ = http.NewRequest(http.MethodPost, broker.URL+"/llm/openai/responses", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session status = %d, want 401", resp.StatusCode)
	}

	// 8. Audit log must never contain real secrets or raw session token.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	for _, forbidden := range []string{realOpenAI, realLinear, created.Token} {
		if strings.Contains(auditText, forbidden) {
			t.Fatalf("audit log leaked sensitive string %q", forbidden)
		}
	}
}

func TestProxyStreamsSSEWithoutBuffering(t *testing.T) {
	releaseSecond := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: chunk-1\n\n")
		flusher.Flush()
		<-releaseSecond
		_, _ = io.WriteString(w, "data: chunk-2\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()
	_ = store.SetStatic("k", vault.NewSecret("real"))

	pol, err := policy.Parse([]byte(fmt.Sprintf(`{
		"name": "sse",
		"routes": {"llm/stream": {"target": "%s", "secret": "k"}}
	}`, upstream.URL)))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	sessMgr := session.NewManager()
	created, err := sessMgr.Create(pol, time.Hour, "sse", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	broker := httptest.NewServer(NewHandler(sessMgr, store, nil))
	defer broker.Close()

	req, _ := http.NewRequest(http.MethodPost, broker.URL+"/llm/stream/responses", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	firstLineCh := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		firstLineCh <- line
	}()

	select {
	case line := <-firstLineCh:
		if strings.TrimSpace(line) != "data: chunk-1" {
			t.Fatalf("unexpected first SSE line: %q", line)
		}
	case <-time.After(2 * time.Second):
		close(releaseSecond)
		t.Fatal("timed out waiting for first SSE chunk (proxy buffered stream)")
	}

	close(releaseSecond)
	rest, _ := io.ReadAll(reader)
	if !strings.Contains(string(rest), "data: chunk-2") {
		t.Fatalf("missing second SSE chunk: %q", string(rest))
	}
}
