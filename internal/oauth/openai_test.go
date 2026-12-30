package oauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/vault"
)

func generateTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return key
}

func makeJWKS(kid string, pub *rsa.PublicKey) map[string]any {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(eBytes),
		}},
	}
}

func signTestJWT(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOpenAIFlowExchangeAndSingleflightRefresh(t *testing.T) {
	key := generateTestRSAKey(t)
	const kid = "test-kid-1"
	const testIssuer = "https://auth.openai.test"

	var expectedNonce atomic.Value
	var refreshCount atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			_ = json.NewEncoder(w).Encode(makeJWKS(kid, &key.PublicKey))
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("client_id") != "issued-client-123" || r.Form.Get("code") != "code-abc" {
				http.Error(w, "bad exchange", http.StatusBadRequest)
				return
			}
			nonce, _ := expectedNonce.Load().(string)
			idTok := signTestJWT(t, key,
				map[string]any{"alg": "RS256", "kid": kid},
				map[string]any{
					"iss":   testIssuer,
					"sub":   "user-1",
					"aud":   "issued-client-123",
					"exp":   time.Now().Add(5 * time.Minute).Unix(),
					"nonce": nonce,
				},
			)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-v1",
				"refresh_token": "refresh-v1",
				"id_token":      idTok,
				"scope":         Scope,
				"expires_in":    120, // inside 3m expiry margin -> triggers refresh immediately
			})
		case "refresh_token":
			n := refreshCount.Add(1)
			time.Sleep(40 * time.Millisecond) // allow concurrent callers to coalesce
			if r.Form.Get("refresh_token") != "refresh-v1" || r.Form.Get("client_id") != "issued-client-123" {
				http.Error(w, "bad refresh", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-v2",
				"refresh_token": "refresh-v2",
				"scope":         Scope,
				"expires_in":    3600,
				"calls":         n,
			})
		default:
			http.Error(w, "unsupported grant", http.StatusBadRequest)
		}
	}))
	defer tokenSrv.Close()

	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()

	// Verify non-OpenAI OAuth providers are strictly rejected.
	if err := store.SetOAuth("anthropic", vault.OAuthCredential{
		Provider:  "anthropic",
		ClientID:  "c",
		Access:    vault.NewSecret("a"),
		Refresh:   vault.NewSecret("r"),
		ExpiresAt: time.Now().Add(time.Hour),
	}); err == nil {
		t.Fatal("expected non-openai oauth provider to be rejected")
	}

	ep := Endpoints{
		Issuer:       testIssuer,
		AuthorizeURL: "https://auth.openai.com/api/accounts/authorize",
		TokenURL:     tokenSrv.URL + "/oauth/token",
		RevokeURL:    tokenSrv.URL + "/oauth/revoke",
		JWKSURL:      tokenSrv.URL + "/.well-known/jwks.json",
		Resource:     Resource,
		RedirectURI:  RedirectURI,
	}
	flow, err := StartOpenAIFlow(store.HostID(), "", ep)
	if err != nil {
		t.Fatalf("StartOpenAIFlow: %v", err)
	}
	expectedNonce.Store(flow.Nonce)

	// Wrong state must be rejected.
	if _, err := ParseCallbackURL(RedirectURI+"?code=code-abc&state=wrong&client_id=issued-client-123", RedirectURI, flow.State, flow.ClientID); err == nil {
		t.Fatal("expected state mismatch error")
	}

	cb, err := ParseCallbackURL(RedirectURI+"?code=code-abc&state="+flow.State+"&client_id=issued-client-123", RedirectURI, flow.State, flow.ClientID)
	if err != nil {
		t.Fatalf("ParseCallbackURL: %v", err)
	}

	cred, err := ExchangeCode(context.Background(), tokenSrv.Client(), flow, cb)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if cred.RevokeURL != ep.RevokeURL {
		t.Fatalf("cred.RevokeURL = %q, want %q", cred.RevokeURL, ep.RevokeURL)
	}
	if err := store.SetOAuth("openai", cred); err != nil {
		t.Fatalf("SetOAuth: %v", err)
	}

	refresher := NewRefresher(store, tokenSrv.Client())

	// Fire 8 concurrent requests; singleflight must coalesce into exactly 1 refresh call.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	tokens := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sec, err := refresher.AccessToken(context.Background(), "openai")
			if err != nil {
				errs <- err
				return
			}
			tokens <- sec.Expose()
		}()
	}
	wg.Wait()
	close(errs)
	close(tokens)

	for err := range errs {
		t.Fatalf("concurrent AccessToken error: %v", err)
	}
	for tok := range tokens {
		if tok != "access-v2" {
			t.Fatalf("got token %q, want access-v2", tok)
		}
	}
	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream refresh call, got %d", got)
	}

	// Verify rotated refresh token and RevokeURL were persisted in vault and subsequent calls hit cache.
	persisted, err := store.GetOAuth("openai")
	if err != nil {
		t.Fatalf("GetOAuth: %v", err)
	}
	if persisted.Refresh.Expose() != "refresh-v2" {
		t.Fatalf("persisted refresh token = %q, want refresh-v2", persisted.Refresh.Expose())
	}
	if persisted.RevokeURL != ep.RevokeURL {
		t.Fatalf("persisted RevokeURL = %q, want %q", persisted.RevokeURL, ep.RevokeURL)
	}
	sec, err := refresher.AccessToken(context.Background(), "openai")
	if err != nil || sec.Expose() != "access-v2" {
		t.Fatalf("cached AccessToken failed: %v", err)
	}
	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("expected no additional refresh call, got %d", got)
	}
}

func TestVerifyIDTokenValidationCases(t *testing.T) {
	key := generateTestRSAKey(t)
	otherKey := generateTestRSAKey(t)
	const kid = "kid-valid"
	const iss = "https://auth.openai.com"
	const aud = "client-abc"
	const nonce = "nonce-xyz"

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(makeJWKS(kid, &key.PublicKey))
	}))
	defer jwksSrv.Close()

	now := time.Now().UTC()
	baseClaims := func() map[string]any {
		return map[string]any{
			"iss":   iss,
			"aud":   aud,
			"exp":   now.Add(10 * time.Minute).Unix(),
			"nonce": nonce,
		}
	}

	// Valid string audience.
	tok := signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, baseClaims())
	if err := verifyIDToken(context.Background(), jwksSrv.Client(), jwksSrv.URL, iss, aud, nonce, tok, now); err != nil {
		t.Fatalf("expected valid id_token to pass, got %v", err)
	}

	// Valid array audience.
	arrClaims := baseClaims()
	arrClaims["aud"] = []string{"other-client", aud}
	tok = signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, arrClaims)
	if err := verifyIDToken(context.Background(), jwksSrv.Client(), jwksSrv.URL, iss, aud, nonce, tok, now); err != nil {
		t.Fatalf("expected array aud id_token to pass, got %v", err)
	}

	cases := []struct {
		name  string
		token string
	}{
		{
			name:  "wrong signature key",
			token: signTestJWT(t, otherKey, map[string]any{"alg": "RS256", "kid": kid}, baseClaims()),
		},
		{
			name:  "alg none rejected",
			token: signTestJWT(t, key, map[string]any{"alg": "none", "kid": kid}, baseClaims()),
		},
		{
			name:  "unknown kid",
			token: signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": "unknown"}, baseClaims()),
		},
		{
			name: "wrong issuer",
			token: func() string {
				c := baseClaims()
				c["iss"] = "https://evil.example"
				return signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, c)
			}(),
		},
		{
			name: "wrong audience",
			token: func() string {
				c := baseClaims()
				c["aud"] = "different-client"
				return signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, c)
			}(),
		},
		{
			name: "expired token",
			token: func() string {
				c := baseClaims()
				c["exp"] = now.Add(-5 * time.Minute).Unix()
				return signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, c)
			}(),
		},
		{
			name: "wrong nonce",
			token: func() string {
				c := baseClaims()
				c["nonce"] = "wrong-nonce"
				return signTestJWT(t, key, map[string]any{"alg": "RS256", "kid": kid}, c)
			}(),
		},
		{
			name:  "empty token",
			token: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyIDToken(context.Background(), jwksSrv.Client(), jwksSrv.URL, iss, aud, nonce, tc.token, now); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestStartOpenAIFlowReusesIssuedClientID(t *testing.T) {
	// First-time sign-in uses dynamic_agent_client and agent_name_hint.
	first, err := StartOpenAIFlow("11111111-2222-4333-8444-555555555555", "", DefaultEndpoints())
	if err != nil {
		t.Fatalf("first flow: %v", err)
	}
	u1, _ := url.Parse(first.AuthURL)
	if got := u1.Query().Get("client_id"); got != DynamicClientID {
		t.Fatalf("first client_id = %q, want %q", got, DynamicClientID)
	}
	if got := u1.Query().Get("agent_name_hint"); got != AgentNameHint {
		t.Fatalf("first agent_name_hint = %q, want %q", got, AgentNameHint)
	}
	if _, err := ParseCallbackURL(RedirectURI+"?code=c1&state="+first.State, RedirectURI, first.State, first.ClientID); err == nil {
		t.Fatal("expected dynamic flow callback without client_id to fail")
	}

	// Returning sign-in reuses issued client_id, omits agent_name_hint, and accepts callback with or without client_id.
	reused, err := StartOpenAIFlow("11111111-2222-4333-8444-555555555555", "issued-client-999", DefaultEndpoints())
	if err != nil {
		t.Fatalf("reused flow: %v", err)
	}
	u2, _ := url.Parse(reused.AuthURL)
	if got := u2.Query().Get("client_id"); got != "issued-client-999" {
		t.Fatalf("reused client_id = %q, want issued-client-999", got)
	}
	if got := u2.Query().Get("agent_name_hint"); got != "" {
		t.Fatalf("reused agent_name_hint = %q, want empty", got)
	}
	cb, err := ParseCallbackURL(RedirectURI+"?code=c2&state="+reused.State, RedirectURI, reused.State, reused.ClientID)
	if err != nil {
		t.Fatalf("reused callback without client_id failed: %v", err)
	}
	if cb.ClientID != "issued-client-999" {
		t.Fatalf("cb.ClientID = %q, want issued-client-999", cb.ClientID)
	}
}

func TestRevokeToken(t *testing.T) {
	var gotToken, gotHint, gotClientID string
	var status atomic.Int32
	status.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		gotToken = r.Form.Get("token")
		gotHint = r.Form.Get("token_type_hint")
		gotClientID = r.Form.Get("client_id")
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	if err := RevokeToken(context.Background(), srv.Client(), srv.URL, "issued-client-123", vault.NewSecret("rt-secret")); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if gotToken != "rt-secret" || gotHint != "refresh_token" || gotClientID != "issued-client-123" {
		t.Fatalf("unexpected revoke form: token=%q hint=%q client_id=%q", gotToken, gotHint, gotClientID)
	}

	status.Store(http.StatusInternalServerError)
	if err := RevokeToken(context.Background(), srv.Client(), srv.URL, "issued-client-123", vault.NewSecret("rt-secret")); err == nil {
		t.Fatal("expected error on HTTP 500 from revoke endpoint")
	}
}
