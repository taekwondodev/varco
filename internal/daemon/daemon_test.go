package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/oauth"
	"github.com/taekwondodev/varco/internal/vault"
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
	dataClient := newTestClient(t)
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
	resp, err := dataClient.Do(req)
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
	resp, err = dataClient.Do(req)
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

	// Release pooled client connections: a spare connection the transport dialed
	// but never used stays in StateNew, which http.Server.Shutdown waits on.
	dataClient.CloseIdleConnections()
	client.httpClient.CloseIdleConnections()
	shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := d.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if _, err := os.Stat(d.AdminSocket()); !os.IsNotExist(err) {
		t.Fatalf("expected admin socket removed on shutdown, got err=%v", err)
	}
}

func TestDaemonAllSlicesEndToEnd(t *testing.T) {
	var llmAuth string
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/responses":
			llmAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "refreshed-openai-access",
				"refresh_token": "refreshed-openai-refresh",
				"scope":         oauth.Scope,
				"expires_in":    3600,
			})
		case "/app/installations/77/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_end_to_end_tok",
				"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		case "/sts":
			exp := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIA_E2E</AccessKeyId><SecretAccessKey>SEC_E2E</SecretAccessKey><SessionToken>TOK_E2E</SessionToken><Expiration>` + exp + `</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAPI.Close()

	// Generate ephemeral SSH + RSA test keys (no real user keys touched).
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sshBlock, _ := ssh.MarshalPrivateKey(edPriv, "test")
	sshPEM := pem.EncodeToMemory(sshBlock)

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})

	dir, err := os.MkdirTemp("/tmp", "vrc-all-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	stateDir := filepath.Join(dir, "state")
	configDir := filepath.Join(dir, "config")
	_ = os.MkdirAll(filepath.Join(configDir, "policies"), 0o700)

	polJSON := fmt.Sprintf(`{
		"name": "full",
		"routes": {
			"llm/openai": {
				"target": "%s/v1",
				"secret": "openai",
				"methods": ["POST"],
				"path_prefixes": ["/responses"]
			}
		},
		"ssh": {
			"keys": ["my-ssh"],
			"allow_unbound": true
		},
		"github": {
			"secret": "my-gh",
			"repositories": ["varco"],
			"permissions": {"contents": "write"}
		},
		"aws": {
			"secret": "my-aws",
			"duration_seconds": 900
		}
	}`, mockAPI.URL)
	_ = os.WriteFile(filepath.Join(configDir, "policies", "full.json"), []byte(polJSON), 0o600)

	d, err := Start(Config{
		StateDir:    stateDir,
		ConfigDir:   configDir,
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
		HTTPClient:  mockAPI.Client(),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	ctx := context.Background()
	admin := NewClient(d.AdminSocket())
	dataClient := newTestClient(t)

	// Store all 4 new credential kinds via admin API.
	if err := admin.SetOAuth(ctx, "openai", vault.OAuthCredential{
		Provider:  oauth.ProviderOpenAI,
		ClientID:  "cid-1",
		TokenURL:  mockAPI.URL + "/oauth/token",
		Resource:  mockAPI.URL + "/v1",
		Access:    vault.NewSecret("stale-access"),
		Refresh:   vault.NewSecret("old-refresh"),
		ExpiresAt: time.Now().UTC().Add(30 * time.Second), // triggers refresh
		Scopes:    []string{oauth.DirectTokenScope},
	}); err != nil {
		t.Fatalf("SetOAuth: %v", err)
	}
	if _, err := admin.SetSSHKey(ctx, "my-ssh", string(sshPEM)); err != nil {
		t.Fatalf("SetSSHKey: %v", err)
	}
	if err := admin.SetGitHubApp(ctx, "my-gh", vault.GitHubAppCredential{
		AppID:          "42",
		InstallationID: "77",
		PrivateKeyPEM:  vault.NewSecret(string(rsaPEM)),
		APIBaseURL:     mockAPI.URL,
	}); err != nil {
		t.Fatalf("SetGitHubApp: %v", err)
	}
	if err := admin.SetAWSRole(ctx, "my-aws", vault.AWSRoleCredential{
		AccessKeyID:     vault.NewSecret("AKIA_TEST"),
		SecretAccessKey: vault.NewSecret("SECRET_TEST"),
		RoleARN:         "arn:aws:iam::123456789012:role/test",
		Region:          "eu-south-1",
		Endpoint:        mockAPI.URL + "/sts",
	}); err != nil {
		t.Fatalf("SetAWSRole: %v", err)
	}

	created, err := admin.CreateSession(ctx, "full", "1h", "e2e")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if created.Env["SSH_AUTH_SOCK"] == "" || created.Env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] == "" || created.Env["GIT_CONFIG_KEY_0"] == "" {
		t.Fatalf("expected SSH, AWS, and GitHub env bindings, got %+v", created.Env)
	}

	// 1. OpenAI OAuth refresh + pass-through.
	req, _ := http.NewRequest(http.MethodPost, d.DataURL()+"/llm/openai/responses", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err := dataClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK || llmAuth != "Bearer refreshed-openai-access" {
		t.Fatalf("OAuth LLM proxy failed: err=%v status=%v auth=%q", err, resp, llmAuth)
	}
	resp.Body.Close()

	// 2. GitHub installation token endpoint.
	req, _ = http.NewRequest(http.MethodPost, d.DataURL()+"/github/token", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	resp, err = dataClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GitHub token failed: err=%v resp=%v", err, resp)
	}
	var ghResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ghResp)
	resp.Body.Close()
	if ghResp.Token != "ghs_end_to_end_tok" {
		t.Fatalf("unexpected GitHub token: %q", ghResp.Token)
	}

	// 3. AWS Container Credentials endpoint using raw Authorization: vrc_... token.
	req, _ = http.NewRequest(http.MethodGet, created.Env["AWS_CONTAINER_CREDENTIALS_FULL_URI"], nil)
	req.Header.Set("Authorization", created.Env["AWS_CONTAINER_AUTHORIZATION_TOKEN"])
	resp, err = dataClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("AWS credentials failed: err=%v resp=%v", err, resp)
	}
	var awsResp struct {
		AccessKeyId string `json:"AccessKeyId"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&awsResp)
	resp.Body.Close()
	if awsResp.AccessKeyId != "ASIA_E2E" {
		t.Fatalf("unexpected AWS AccessKeyId: %q", awsResp.AccessKeyId)
	}

	// 4. Revoke session -> per-session SSH socket is unlinked automatically.
	sshSock := created.Env["SSH_AUTH_SOCK"]
	if err := admin.RevokeSession(ctx, created.Info.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := os.Stat(sshSock); !os.IsNotExist(err) {
		t.Fatalf("expected SSH socket %s unlinked after revoke", sshSock)
	}

	// 5. Check endpoint passes when all secrets and kinds match.
	rep, err := admin.Check(ctx)
	if err != nil || !rep.OK || rep.PoliciesChecked != 1 {
		t.Fatalf("expected Check OK, got %+v err=%v", rep, err)
	}
	// Deleting a required secret makes Check fail with an actionable issue.
	_, _ = admin.DeleteSecret(ctx, "my-aws")
	rep, err = admin.Check(ctx)
	if err != nil || rep.OK || len(rep.Issues) == 0 {
		t.Fatalf("expected Check failure after deleting my-aws, got %+v err=%v", rep, err)
	}

	// 6. Remote Shutdown (varco down) cleanly closes daemon and signals Done().
	// Idle client connections are released first so the drain is normally
	// immediate; the wait still exceeds the grace period because a spare
	// connection dialed during the shutdown request itself is only
	// force-closed once the grace period ends.
	dataClient.CloseIdleConnections()
	admin.httpClient.CloseIdleConnections()
	if err := admin.Shutdown(ctx); err != nil {
		t.Fatalf("admin.Shutdown: %v", err)
	}
	select {
	case <-d.Done():
	case <-time.After(remoteShutdownGrace + 5*time.Second):
		t.Fatal("daemon did not shut down via POST /v1/shutdown")
	}
}

func TestDaemonStartupCleansOrphanSSHSockets(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vrc-orph-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	stateDir := filepath.Join(dir, "state")
	_ = os.MkdirAll(stateDir, 0o700)
	orphan := filepath.Join(stateDir, "ssh-deadbeef.sock")
	if err := os.WriteFile(orphan, nil, 0o600); err != nil {
		t.Fatalf("create orphan sock: %v", err)
	}

	d, err := Start(Config{
		StateDir:    stateDir,
		ConfigDir:   filepath.Join(dir, "config"),
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan ssh socket removed on startup, got err=%v", err)
	}
}

// TestDaemonShutdownForceClosesConnectionsAtDeadline pins that a graceful
// shutdown which runs out of time tears down remaining data-plane connections
// instead of leaving them attached to a daemon whose vault is already closed.
func TestDaemonShutdownForceClosesConnectionsAtDeadline(t *testing.T) {
	upstreamStarted := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(upstreamStarted)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer close(release)

	dir, err := os.MkdirTemp("/tmp", "vrc-shut-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "policies"), 0o700); err != nil {
		t.Fatalf("mkdir policies: %v", err)
	}
	polJSON := fmt.Sprintf(`{
		"name": "default",
		"routes": {
			"http/slow": {"target": "%s", "secret": "slow-key", "methods": ["GET"], "path_prefixes": ["/"]}
		}
	}`, upstream.URL)
	if err := os.WriteFile(filepath.Join(configDir, "policies", "default.json"), []byte(polJSON), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	d, err := Start(Config{
		StateDir:    filepath.Join(dir, "state"),
		ConfigDir:   configDir,
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()
	ctx := context.Background()
	admin := NewClient(d.AdminSocket())
	if err := admin.SetSecret(ctx, "slow-key", "slow-secret"); err != nil {
		t.Fatalf("SetSecret: %v", err)
	}
	created, err := admin.CreateSession(ctx, "default", "5m", "shutdown-deadline")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	client := newTestClient(t)
	reqErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, d.DataURL()+"/http/slow/stream", nil)
		req.Header.Set("Authorization", "Bearer "+created.Token)
		resp, err := client.Do(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		reqErr <- err
	}()
	select {
	case <-upstreamStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("proxied request never reached upstream")
	}

	shutCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := d.Shutdown(shutCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown with an in-flight request = %v, want context.DeadlineExceeded", err)
	}
	select {
	case <-d.Done():
	default:
		t.Fatal("Done() not closed after Shutdown returned")
	}
	select {
	case err := <-reqErr:
		if err == nil {
			t.Fatal("in-flight request completed normally; want it cut off by forced close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight data-plane connection survived Shutdown deadline")
	}
}

func TestDaemonShutdownRevokesSessionsBeforeDrainingRequests(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
	}))
	defer upstream.Close()
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()

	dir, err := os.MkdirTemp("/tmp", "vrc-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "policies"), 0o700); err != nil {
		t.Fatalf("mkdir policies: %v", err)
	}
	polJSON := fmt.Sprintf(`{"name":"default","routes":{"http/slow":{"target":"%s","secret":"k"}}}`, upstream.URL)
	if err := os.WriteFile(filepath.Join(configDir, "policies", "default.json"), []byte(polJSON), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	d, err := Start(Config{
		StateDir:    filepath.Join(dir, "state"),
		ConfigDir:   configDir,
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	admin := NewClient(d.AdminSocket())
	ctx := context.Background()
	if err := admin.SetSecret(ctx, "k", "v"); err != nil {
		t.Fatalf("SetSecret: %v", err)
	}
	created, err := admin.CreateSession(ctx, "default", "", "slow")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cleaned := make(chan struct{})
	d.sessions.AttachCleanup(created.Info.ID, "", func() { close(cleaned) })

	httpClient := newTestClient(t)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, d.DataURL()+"/http/slow/wait", nil)
		req.Header.Set("Authorization", "Bearer "+created.Token)
		if resp, err := httpClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request never reached upstream")
	}

	shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() { _ = d.Shutdown(shutCtx) }()

	// Session cleanups (which close egress tunnels and forwards) must not wait
	// for in-flight data-plane requests to drain.
	select {
	case <-cleaned:
	case <-time.After(time.Second):
		t.Fatal("session cleanup did not run within 1s of Shutdown while a request was in flight")
	}
	releaseOnce()
	select {
	case <-d.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not finish shutting down")
	}
}

func TestDaemonOAuthRevocationAndClientIDRetention(t *testing.T) {
	var revokeStatus atomic.Int32
	revokeStatus.Store(http.StatusOK)
	var revokeCalls atomic.Int32
	var lastToken, lastClientID atomic.Value

	revokeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		revokeCalls.Add(1)
		_ = r.ParseForm()
		lastToken.Store(r.Form.Get("token"))
		lastClientID.Store(r.Form.Get("client_id"))
		w.WriteHeader(int(revokeStatus.Load()))
	}))
	defer revokeSrv.Close()

	dir, err := os.MkdirTemp("/tmp", "vrc-rev-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	d, err := Start(Config{
		StateDir:    filepath.Join(dir, "state"),
		ConfigDir:   filepath.Join(dir, "config"),
		DataAddr:    "127.0.0.1:0",
		KeyProvider: keychain.NewMemoryProvider(nil),
		HTTPClient:  revokeSrv.Client(),
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	ctx := context.Background()
	admin := NewClient(d.AdminSocket())

	cred := vault.OAuthCredential{
		Provider:  oauth.ProviderOpenAI,
		ClientID:  "issued-client-777",
		TokenURL:  revokeSrv.URL + "/token",
		RevokeURL: revokeSrv.URL + "/revoke",
		Resource:  oauth.Resource,
		Access:    vault.NewSecret("access-1"),
		Refresh:   vault.NewSecret("refresh-1"),
		ExpiresAt: time.Now().Add(time.Hour),
		Scopes:    []string{oauth.DirectTokenScope},
	}
	if err := admin.SetOAuth(ctx, "openai", cred); err != nil {
		t.Fatalf("SetOAuth: %v", err)
	}

	// Deleting revokes the refresh token remotely and deletes locally.
	warn, err := admin.DeleteSecret(ctx, "openai")
	if err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if warn != "" {
		t.Fatalf("unexpected warning: %q", warn)
	}
	if got := revokeCalls.Load(); got != 1 {
		t.Fatalf("revoke calls = %d, want 1", got)
	}
	if lastToken.Load() != "refresh-1" || lastClientID.Load() != "issued-client-777" {
		t.Fatalf("unexpected revoke payload: token=%v client_id=%v", lastToken.Load(), lastClientID.Load())
	}

	// Issued client_id is retained in Status so the next sign-in reuses it.
	st, err := admin.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if got := st.OAuthClients["openai"]; got != "issued-client-777" {
		t.Fatalf("Status.OAuthClients[openai] = %q, want issued-client-777", got)
	}

	// If remote revocation fails, local deletion still succeeds with a warning.
	revokeStatus.Store(http.StatusInternalServerError)
	if err := admin.SetOAuth(ctx, "openai", cred); err != nil {
		t.Fatalf("SetOAuth 2: %v", err)
	}
	warn, err = admin.DeleteSecret(ctx, "openai")
	if err != nil {
		t.Fatalf("DeleteSecret on revoke failure: %v", err)
	}
	if warn == "" {
		t.Fatal("expected warning when remote revocation fails")
	}
	items, err := admin.ListSecrets(ctx)
	if err != nil || len(items) != 0 {
		t.Fatalf("expected secret deleted locally despite revoke error, got items=%+v err=%v", items, err)
	}
}

// newTestClient returns an HTTP client with its own connection pool, released at
// test cleanup so it cannot leak into later tests. Callers expecting a prompt
// daemon drain must call CloseIdleConnections before shutting the daemon down.
func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}
