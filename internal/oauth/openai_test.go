package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/vault"
)

func TestOpenAIFlowExchangeAndSingleflightRefresh(t *testing.T) {
	var refreshCount atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-v1",
				"refresh_token": "refresh-v1",
				"id_token":      "id-tok",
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
		AuthorizeURL: "https://auth.openai.com/api/accounts/authorize",
		TokenURL:     tokenSrv.URL,
		Resource:     Resource,
		RedirectURI:  RedirectURI,
	}
	flow, err := StartOpenAIFlow(store.HostID(), ep)
	if err != nil {
		t.Fatalf("StartOpenAIFlow: %v", err)
	}

	// Wrong state must be rejected.
	if _, err := ParseCallbackURL(RedirectURI+"?code=code-abc&state=wrong&client_id=issued-client-123", RedirectURI, flow.State); err == nil {
		t.Fatal("expected state mismatch error")
	}

	cb, err := ParseCallbackURL(RedirectURI+"?code=code-abc&state="+flow.State+"&client_id=issued-client-123", RedirectURI, flow.State)
	if err != nil {
		t.Fatalf("ParseCallbackURL: %v", err)
	}

	cred, err := ExchangeCode(context.Background(), tokenSrv.Client(), flow, cb)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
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

	// Verify rotated refresh token was persisted in vault and subsequent calls hit cache.
	persisted, err := store.GetOAuth("openai")
	if err != nil {
		t.Fatalf("GetOAuth: %v", err)
	}
	if persisted.Refresh.Expose() != "refresh-v2" {
		t.Fatalf("persisted refresh token = %q, want refresh-v2", persisted.Refresh.Expose())
	}
	sec, err := refresher.AccessToken(context.Background(), "openai")
	if err != nil || sec.Expose() != "access-v2" {
		t.Fatalf("cached AccessToken failed: %v", err)
	}
	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("expected no additional refresh call, got %d", got)
	}
}
