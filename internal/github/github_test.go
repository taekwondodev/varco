package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

func TestGitHubAppJWTVerificationMintAndCache(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	})

	var calls atomic.Int32
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/app/installations/9999/access_tokens" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(auth, ".")
		if len(parts) != 3 {
			http.Error(w, "bad jwt", http.StatusUnauthorized)
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			http.Error(w, "bad sig encoding", http.StatusUnauthorized)
			return
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
			http.Error(w, "invalid jwt signature", http.StatusUnauthorized)
			return
		}
		var body struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if len(body.Repositories) != 1 || body.Repositories[0] != "varco" || body.Permissions["contents"] != "write" {
			http.Error(w, "unexpected scope", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "ghs_scoped_installation_token",
			"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		})
	}))
	defer mockGH.Close()

	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()

	if err := store.SetGitHubApp("my-gh-app", vault.GitHubAppCredential{
		AppID:          "12345",
		InstallationID: "9999",
		PrivateKeyPEM:  vault.NewSecret(string(pemBytes)),
		APIBaseURL:     mockGH.URL,
	}); err != nil {
		t.Fatalf("SetGitHubApp: %v", err)
	}

	broker := NewBroker(store, mockGH.Client())
	grant := &policy.GitHubGrant{
		Secret:       "my-gh-app",
		Repositories: []string{"varco"},
		Permissions:  map[string]string{"contents": "write"},
	}

	tok1, err := broker.MintToken(context.Background(), "sess1", grant)
	if err != nil || tok1.Token != "ghs_scoped_installation_token" {
		t.Fatalf("MintToken 1 failed: %+v err=%v", tok1, err)
	}
	tok2, err := broker.MintToken(context.Background(), "sess1", grant)
	if err != nil || tok2.Token != tok1.Token {
		t.Fatalf("MintToken 2 (cached) failed: %+v err=%v", tok2, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 GitHub API call (cached), got %d", got)
	}

	broker.DropSession("sess1")
	if _, err := broker.MintToken(context.Background(), "sess1", grant); err != nil {
		t.Fatalf("MintToken after drop failed: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 GitHub API calls after cache drop, got %d", got)
	}
}
