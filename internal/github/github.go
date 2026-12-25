package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

const (
	DefaultAPIBaseURL = "https://api.github.com"
	cacheMargin       = 2 * time.Minute
)

type InstallationToken struct {
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Repositories []string  `json:"repositories,omitempty"`
}

type cachedToken struct {
	token     vault.Secret
	expiresAt time.Time
	repos     []string
}

type Broker struct {
	vault      *vault.Store
	httpClient *http.Client
	now        func() time.Time

	mu    sync.Mutex
	cache map[string]cachedToken
}

func NewBroker(store *vault.Store, httpClient *http.Client) *Broker {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	return &Broker{
		vault:      store,
		httpClient: httpClient,
		now:        func() time.Time { return time.Now().UTC() },
		cache:      make(map[string]cachedToken),
	}
}

func (b *Broker) SetClock(fn func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = fn
}

func (b *Broker) DropSession(sessionID string) {
	b.mu.Lock()
	delete(b.cache, sessionID)
	b.mu.Unlock()
}

func (b *Broker) MintToken(ctx context.Context, sessionID string, grant *policy.GitHubGrant) (InstallationToken, error) {
	if grant == nil {
		return InstallationToken{}, errors.New("github grant is required")
	}

	b.mu.Lock()
	now := b.now()
	if cached, ok := b.cache[sessionID]; ok && now.Add(cacheMargin).Before(cached.expiresAt) {
		b.mu.Unlock()
		return InstallationToken{
			Token:        cached.token.Expose(),
			ExpiresAt:    cached.expiresAt,
			Repositories: cached.repos,
		}, nil
	}
	b.mu.Unlock()

	cred, err := b.vault.GetGitHubApp(grant.Secret)
	if err != nil {
		return InstallationToken{}, err
	}

	jwtToken, err := SignAppJWT(cred.AppID, []byte(cred.PrivateKeyPEM.Expose()), now)
	if err != nil {
		return InstallationToken{}, err
	}

	apiBase := strings.TrimRight(cred.APIBaseURL, "/")
	if apiBase == "" {
		apiBase = DefaultAPIBaseURL
	}
	endpoint := fmt.Sprintf("%s/app/installations/%s/access_tokens", apiBase, cred.InstallationID)

	reqPayload := make(map[string]any)
	if len(grant.Repositories) > 0 {
		reqPayload["repositories"] = grant.Repositories
	}
	if len(grant.Permissions) > 0 {
		reqPayload["permissions"] = grant.Permissions
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return InstallationToken{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return InstallationToken{}, err
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return InstallationToken{}, fmt.Errorf("github installation token request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return InstallationToken{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return InstallationToken{}, fmt.Errorf("github api returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return InstallationToken{}, fmt.Errorf("decode github token response: %w", err)
	}
	if parsed.Token == "" || parsed.ExpiresAt.IsZero() {
		return InstallationToken{}, errors.New("github token response missing token or expires_at")
	}

	repos := make([]string, len(grant.Repositories))
	copy(repos, grant.Repositories)

	b.mu.Lock()
	b.cache[sessionID] = cachedToken{
		token:     vault.NewSecret(parsed.Token),
		expiresAt: parsed.ExpiresAt.UTC(),
		repos:     repos,
	}
	b.mu.Unlock()

	return InstallationToken{
		Token:        parsed.Token,
		ExpiresAt:    parsed.ExpiresAt.UTC(),
		Repositories: repos,
	}, nil
}

func SignAppJWT(appID string, privateKeyPEM []byte, now time.Time) (string, error) {
	rsaKey, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claimsBytes, err := json.Marshal(struct {
		IAT int64  `json:"iat"`
		EXP int64  `json:"exp"`
		ISS string `json:"iss"`
	}{
		IAT: now.Add(-60 * time.Second).Unix(),
		EXP: now.Add(9 * time.Minute).Unix(),
		ISS: appID,
	})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := header + "." + payload

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign github app jwt: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse rsa private key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rsaKey, nil
}
