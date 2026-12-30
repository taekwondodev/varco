package oauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/vault"
)

const (
	ProviderOpenAI   = "openai"
	DynamicClientID  = "dynamic_agent_client"
	AgentNameHint    = "varco"
	Issuer           = "https://auth.openai.com"
	AuthorizeURL     = "https://auth.openai.com/api/accounts/authorize"
	TokenURL         = "https://auth.openai.com/api/accounts/oauth/token"
	RevokeURL        = "https://auth.openai.com/api/accounts/oauth/revoke"
	JWKSURL          = "https://auth.openai.com/.well-known/jwks.json"
	Resource         = "https://api.openai.com/v1"
	CallbackAddr     = "127.0.0.1:1455"
	CallbackPath     = "/auth/callback"
	RedirectURI      = "http://127.0.0.1:1455/auth/callback"
	DirectTokenScope = "chatgpt.tokens.use.direct"
	Scope            = "openid profile email offline_access resource.invoke " + DirectTokenScope
	ExpiryMargin     = 3 * time.Minute
	idTokenClockSkew = 60 * time.Second
)

var ErrUnsupportedProvider = errors.New("only openai oauth subscription is supported")

type Endpoints struct {
	Issuer       string
	AuthorizeURL string
	TokenURL     string
	RevokeURL    string
	JWKSURL      string
	Resource     string
	CallbackAddr string
	RedirectURI  string
}

func DefaultEndpoints() Endpoints {
	return Endpoints{
		Issuer:       Issuer,
		AuthorizeURL: AuthorizeURL,
		TokenURL:     TokenURL,
		RevokeURL:    RevokeURL,
		JWKSURL:      JWKSURL,
		Resource:     Resource,
		CallbackAddr: CallbackAddr,
		RedirectURI:  RedirectURI,
	}
}

func (e Endpoints) withDefaults() Endpoints {
	if e.Issuer == "" {
		e.Issuer = Issuer
	}
	if e.AuthorizeURL == "" {
		e.AuthorizeURL = AuthorizeURL
	}
	if e.TokenURL == "" {
		e.TokenURL = TokenURL
	}
	if e.RevokeURL == "" {
		e.RevokeURL = RevokeURL
	}
	if e.JWKSURL == "" {
		e.JWKSURL = JWKSURL
	}
	if e.Resource == "" {
		e.Resource = Resource
	}
	if e.CallbackAddr == "" {
		e.CallbackAddr = CallbackAddr
	}
	if e.RedirectURI == "" {
		e.RedirectURI = RedirectURI
	}
	return e
}

type PKCE struct {
	Verifier  string
	Challenge string
}

func GeneratePKCE() (PKCE, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return PKCE{}, fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return PKCE{Verifier: verifier, Challenge: challenge}, nil
}

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type AuthFlow struct {
	Endpoints Endpoints
	ClientID  string
	PKCE      PKCE
	State     string
	Nonce     string
	AuthURL   string
}

func StartOpenAIFlow(hostID, clientID string, ep Endpoints) (*AuthFlow, error) {
	if strings.TrimSpace(hostID) == "" {
		return nil, errors.New("host_id UUID is required for OpenAI OAuth")
	}
	ep = ep.withDefaults()

	pkce, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}
	state, err := randomBase64URL(32)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBase64URL(32)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(ep.AuthorizeURL)
	if err != nil {
		return nil, fmt.Errorf("parse authorize url: %w", err)
	}
	effectiveClientID := strings.TrimSpace(clientID)
	if effectiveClientID == "" {
		effectiveClientID = DynamicClientID
	}

	q := url.Values{}
	q.Set("client_id", effectiveClientID)
	if effectiveClientID == DynamicClientID {
		q.Set("agent_name_hint", AgentNameHint)
	}
	q.Set("ext_agent_host_id", "urn:uuid:"+strings.ToLower(strings.TrimSpace(hostID)))
	q.Set("response_type", "code")
	q.Set("redirect_uri", ep.RedirectURI)
	q.Set("resource", ep.Resource)
	q.Set("scope", Scope)
	q.Set("state", state)
	q.Set("code_challenge", pkce.Challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("nonce", nonce)
	u.RawQuery = q.Encode()

	return &AuthFlow{
		Endpoints: ep,
		ClientID:  effectiveClientID,
		PKCE:      pkce,
		State:     state,
		Nonce:     nonce,
		AuthURL:   u.String(),
	}, nil
}

type CallbackResult struct {
	Code     string
	ClientID string
}

func ParseCallbackURL(rawURL, expectedRedirectURI, expectedState, expectedClientID string) (CallbackResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return CallbackResult{}, fmt.Errorf("invalid callback URL: %w", err)
	}
	exp, err := url.Parse(expectedRedirectURI)
	if err != nil {
		return CallbackResult{}, fmt.Errorf("invalid expected redirect URI: %w", err)
	}
	if u.Scheme != exp.Scheme || u.Host != exp.Host || u.Path != exp.Path {
		return CallbackResult{}, fmt.Errorf("callback URL must match %s", expectedRedirectURI)
	}
	if errParam := u.Query().Get("error"); errParam != "" {
		return CallbackResult{}, fmt.Errorf("authorization failed: %s", errParam)
	}
	code := strings.TrimSpace(u.Query().Get("code"))
	if code == "" {
		return CallbackResult{}, errors.New("callback URL missing authorization code")
	}
	state := strings.TrimSpace(u.Query().Get("state"))
	if state == "" || state != expectedState {
		return CallbackResult{}, errors.New("oauth state mismatch")
	}
	clientID := strings.TrimSpace(u.Query().Get("client_id"))
	if clientID == "" {
		if trimmed := strings.TrimSpace(expectedClientID); trimmed != "" && trimmed != DynamicClientID {
			clientID = trimmed
		} else {
			return CallbackResult{}, errors.New("callback URL missing issued client_id")
		}
	}
	return CallbackResult{Code: code, ClientID: clientID}, nil
}

// ListenCallback starts the temporary local callback listener on CallbackAddr
// and delivers the validated result on the returned channel.
func ListenCallback(ctx context.Context, flow *AuthFlow) (<-chan CallbackResult, <-chan error, func(), error) {
	ln, err := net.Listen("tcp", flow.Endpoints.CallbackAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listen oauth callback %s: %w", flow.Endpoints.CallbackAddr, err)
	}
	resCh := make(chan CallbackResult, 1)
	errCh := make(chan error, 1)
	var once sync.Once

	mux := http.NewServeMux()
	mux.HandleFunc(CallbackPath, func(w http.ResponseWriter, r *http.Request) {
		full := flow.Endpoints.RedirectURI + "?" + r.URL.RawQuery
		cb, parseErr := ParseCallbackURL(full, flow.Endpoints.RedirectURI, flow.State, flow.ClientID)
		if parseErr != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "varco: "+parseErr.Error()+"\n")
			once.Do(func() { errCh <- parseErr })
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Signed in to OpenAI via varco. You may close this tab.\n")
		once.Do(func() { resCh <- cb })
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = srv.Serve(ln)
	}()

	cleanup := func() {
		_ = srv.Close()
	}
	go func() {
		<-ctx.Done()
		cleanup()
	}()
	return resCh, errCh, cleanup, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
}

func ExchangeCode(ctx context.Context, httpClient *http.Client, flow *AuthFlow, cb CallbackResult) (vault.OAuthCredential, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	ep := flow.Endpoints.withDefaults()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", cb.ClientID)
	form.Set("code", cb.Code)
	form.Set("code_verifier", flow.PKCE.Verifier)
	form.Set("redirect_uri", ep.RedirectURI)
	form.Set("resource", ep.Resource)

	tok, err := postToken(ctx, httpClient, ep.TokenURL, form)
	if err != nil {
		return vault.OAuthCredential{}, err
	}
	now := time.Now().UTC()
	if err := verifyIDToken(ctx, httpClient, ep.JWKSURL, ep.Issuer, cb.ClientID, flow.Nonce, tok.IDToken, now); err != nil {
		return vault.OAuthCredential{}, fmt.Errorf("verify openai id_token: %w", err)
	}
	return buildCredential(tok, cb.ClientID, ep.TokenURL, ep.RevokeURL, ep.Resource, now)
}

func RevokeToken(ctx context.Context, httpClient *http.Client, revokeURL, clientID string, refreshToken vault.Secret) error {
	if strings.TrimSpace(clientID) == "" || refreshToken.Empty() {
		return errors.New("client_id and refresh_token are required for revocation")
	}
	if strings.TrimSpace(revokeURL) == "" {
		revokeURL = RevokeURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{}
	form.Set("token", refreshToken.Expose())
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", clientID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, revokeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("oauth revoke request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("oauth revoke endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type idTokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type idTokenClaims struct {
	Iss   string          `json:"iss"`
	Aud   json.RawMessage `json:"aud"`
	Exp   int64           `json:"exp"`
	Nbf   int64           `json:"nbf"`
	Nonce string          `json:"nonce"`
}

func verifyIDToken(ctx context.Context, httpClient *http.Client, jwksURL, expectedIssuer, expectedAudience, expectedNonce, rawToken string, now time.Time) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return errors.New("missing id_token")
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return errors.New("malformed jwt")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode header: %w", err)
	}
	var hdr idTokenHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("parse header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return fmt.Errorf("unsupported alg %q", hdr.Alg)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	keys, err := fetchJWKS(ctx, httpClient, jwksURL, hdr.Kid)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	verified := false
	for _, pub := range keys {
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("invalid signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode payload: %w", err)
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("parse claims: %w", err)
	}
	if claims.Iss != expectedIssuer {
		return fmt.Errorf("issuer mismatch: got %q, want %q", claims.Iss, expectedIssuer)
	}
	auds, err := parseAudience(claims.Aud)
	if err != nil {
		return fmt.Errorf("invalid audience: %w", err)
	}
	if !slices.Contains(auds, expectedAudience) {
		return fmt.Errorf("audience mismatch: %q not in %v", expectedAudience, auds)
	}
	if claims.Exp <= 0 {
		return errors.New("missing exp claim")
	}
	if !now.Before(time.Unix(claims.Exp, 0).Add(idTokenClockSkew)) {
		return errors.New("token expired")
	}
	if claims.Nbf > 0 && now.Add(idTokenClockSkew).Before(time.Unix(claims.Nbf, 0)) {
		return errors.New("token not yet valid")
	}
	if claims.Nonce == "" || claims.Nonce != expectedNonce {
		return errors.New("nonce mismatch")
	}
	return nil
}

func fetchJWKS(ctx context.Context, httpClient *http.Client, jwksURL, kid string) ([]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	var keys []*rsa.PublicKey
	for _, k := range doc.Keys {
		if k.Kty != "RSA" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		if kid != "" && k.Kid != kid {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no matching RSA key in jwks (kid=%q)", kid)
	}
	return keys, nil
}

func parseRSAPublicKey(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid jwk modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("invalid jwk exponent")
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, errors.New("exponent overflow")
	}
	e := int(eBig.Int64())
	if e <= 1 {
		return nil, errors.New("invalid rsa exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 {
		return nil, errors.New("invalid rsa modulus")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("missing aud claim")
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return nil, errors.New("empty aud claim")
		}
		return []string{single}, nil
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		if len(multi) == 0 {
			return nil, errors.New("empty aud array")
		}
		return multi, nil
	}
	return nil, errors.New("aud must be string or string array")
}

func postToken(ctx context.Context, client *http.Client, tokenURL string, form url.Values) (tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return tokenResponse{}, fmt.Errorf("oauth token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokenResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return tokenResponse{}, fmt.Errorf("oauth token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return tokenResponse{}, fmt.Errorf("decode oauth token response: %w", err)
	}
	return parsed, nil
}

func buildCredential(tok tokenResponse, clientID, tokenURL, revokeURL, resource string, now time.Time) (vault.OAuthCredential, error) {
	if strings.TrimSpace(tok.AccessToken) == "" || strings.TrimSpace(tok.RefreshToken) == "" {
		return vault.OAuthCredential{}, errors.New("oauth token response missing access_token or refresh_token")
	}
	if tok.ExpiresIn <= 0 {
		return vault.OAuthCredential{}, fmt.Errorf("oauth token response has invalid expires_in %d", tok.ExpiresIn)
	}
	scopes := strings.Fields(tok.Scope)
	hasDirect := false
	for _, sc := range scopes {
		if sc == DirectTokenScope {
			hasDirect = true
			break
		}
	}
	if !hasDirect {
		return vault.OAuthCredential{}, fmt.Errorf("oauth grant missing required scope %q", DirectTokenScope)
	}

	return vault.OAuthCredential{
		Provider:  ProviderOpenAI,
		ClientID:  clientID,
		TokenURL:  tokenURL,
		RevokeURL: revokeURL,
		Resource:  resource,
		Access:    vault.NewSecret(tok.AccessToken),
		Refresh:   vault.NewSecret(tok.RefreshToken),
		ExpiresAt: now.Add(time.Duration(tok.ExpiresIn) * time.Second),
		Scopes:    scopes,
	}, nil
}

// Refresher owns all OpenAI OAuth token refreshes for the vault using a per-credential
// singleflight barrier so concurrent requests never trigger duplicate refresh-token rotation.
type Refresher struct {
	store      *vault.Store
	httpClient *http.Client
	now        func() time.Time

	mu       sync.Mutex
	inFlight map[string]*refreshCall
}

type refreshCall struct {
	done   chan struct{}
	secret vault.Secret
	err    error
}

func NewRefresher(store *vault.Store, httpClient *http.Client) *Refresher {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Refresher{
		store:      store,
		httpClient: httpClient,
		now:        func() time.Time { return time.Now().UTC() },
		inFlight:   make(map[string]*refreshCall),
	}
}

func (r *Refresher) SetClock(fn func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = fn
}

func (r *Refresher) AccessToken(ctx context.Context, name string) (vault.Secret, error) {
	cred, err := r.store.GetOAuth(name)
	if err != nil {
		return vault.Secret{}, err
	}
	if cred.Provider != ProviderOpenAI {
		return vault.Secret{}, fmt.Errorf("%w: %s", ErrUnsupportedProvider, cred.Provider)
	}

	r.mu.Lock()
	now := r.now()
	if now.Add(ExpiryMargin).Before(cred.ExpiresAt) && !cred.Access.Empty() {
		r.mu.Unlock()
		return cred.Access, nil
	}
	if call, ok := r.inFlight[name]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			return call.secret, call.err
		case <-ctx.Done():
			return vault.Secret{}, ctx.Err()
		}
	}
	call := &refreshCall{done: make(chan struct{})}
	r.inFlight[name] = call
	r.mu.Unlock()

	secret, refreshErr := r.doRefresh(ctx, name, cred)

	r.mu.Lock()
	call.secret = secret
	call.err = refreshErr
	close(call.done)
	delete(r.inFlight, name)
	r.mu.Unlock()

	return secret, refreshErr
}

func (r *Refresher) doRefresh(ctx context.Context, name string, cred vault.OAuthCredential) (vault.Secret, error) {
	// Re-check vault in case another goroutine finished refreshing right before us.
	latest, err := r.store.GetOAuth(name)
	if err == nil && r.now().Add(ExpiryMargin).Before(latest.ExpiresAt) && !latest.Access.Empty() {
		return latest.Access, nil
	}
	if err == nil {
		cred = latest
	}

	tokenURL := cred.TokenURL
	if tokenURL == "" {
		tokenURL = TokenURL
	}
	resource := cred.Resource
	if resource == "" {
		resource = Resource
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", cred.ClientID)
	form.Set("refresh_token", cred.Refresh.Expose())
	form.Set("resource", resource)

	// Do not cancel an in-flight rotating refresh on caller abort so rotated refresh tokens are never lost.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	tok, err := postToken(refreshCtx, r.httpClient, tokenURL, form)
	if err != nil {
		return vault.Secret{}, err
	}
	updated, err := buildCredential(tok, cred.ClientID, tokenURL, cred.RevokeURL, resource, r.now())
	if err != nil {
		return vault.Secret{}, err
	}
	if err := r.store.SetOAuth(name, updated); err != nil {
		return vault.Secret{}, fmt.Errorf("persist refreshed oauth token: %w", err)
	}
	return updated.Access, nil
}
