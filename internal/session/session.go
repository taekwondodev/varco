package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
)

const TokenPrefix = "vrc_"

var (
	ErrSessionNotFound = errors.New("session not found")
)

type Session struct {
	ID          string
	Label       string
	Policy      *policy.Policy
	CreatedAt   time.Time
	ExpiresAt   time.Time
	SSHAuthSock string
	tokenHash   [32]byte
	revoked     bool
	reqTimes    []time.Time
	cleanups    []func()
	expTimer    *time.Timer
}

type Info struct {
	ID          string    `json:"id"`
	Label       string    `json:"label,omitempty"`
	Policy      string    `json:"policy"`
	SSHAuthSock string    `json:"ssh_auth_sock,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type Created struct {
	Info  Info              `json:"info"`
	Token string            `json:"token"`
	Env   map[string]string `json:"env,omitempty"`
}

type Manager struct {
	mu           sync.Mutex
	now          func() time.Time
	useRealClock bool
	byID         map[string]*Session
	byHash       map[[32]byte]*Session
}

func NewManager() *Manager {
	return &Manager{
		now:          func() time.Time { return time.Now().UTC() },
		useRealClock: true,
		byID:         make(map[string]*Session),
		byHash:       make(map[[32]byte]*Session),
	}
}

func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
	m.useRealClock = false
}

func (m *Manager) Create(pol *policy.Policy, ttl time.Duration, label string, baseURL string) (Created, error) {
	if pol == nil {
		return Created{}, errors.New("policy is required")
	}
	if ttl <= 0 {
		ttl = pol.ParsedTTL
		if ttl <= 0 {
			ttl = policy.DefaultTTL
		}
	}
	if ttl > policy.MaxTTL {
		return Created{}, fmt.Errorf("ttl %s exceeds max %s", ttl, policy.MaxTTL)
	}

	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		return Created{}, fmt.Errorf("generate session token: %w", err)
	}
	token := TokenPrefix + base64.RawURLEncoding.EncodeToString(rawToken)
	clear(rawToken)

	idBytes := make([]byte, 4)
	if _, err := rand.Read(idBytes); err != nil {
		return Created{}, fmt.Errorf("generate session id: %w", err)
	}
	id := hex.EncodeToString(idBytes)
	hash := sha256.Sum256([]byte(token))

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	s := &Session{
		ID:        id,
		Label:     label,
		Policy:    pol,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		tokenHash: hash,
	}
	if m.useRealClock {
		sessionID := id
		s.expTimer = time.AfterFunc(ttl, func() {
			m.expireIfDue(sessionID)
		})
	}
	m.byID[id] = s
	m.byHash[hash] = s

	env := make(map[string]string, len(pol.Env)+10)
	env["VARCO_URL"] = baseURL
	env["VARCO_TOKEN"] = token
	proxyURL, noProxy := buildProxyEnv(baseURL, token)
	if pol.Egress != nil && proxyURL != "" {
		env["VARCO_PROXY_URL"] = proxyURL
		env["HTTP_PROXY"] = proxyURL
		env["HTTPS_PROXY"] = proxyURL
		env["NO_PROXY"] = noProxy
	}
	if pol.AWS != nil {
		env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = baseURL + "/aws/credentials"
		env["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = token
	}
	if pol.GitHub != nil {
		env["GIT_CONFIG_COUNT"] = "1"
		env["GIT_CONFIG_KEY_0"] = "credential.https://github.com.helper"
		env["GIT_CONFIG_VALUE_0"] = "!varco git-credential"
	}
	for k, tmpl := range pol.Env {
		val := tmpl
		val = replaceAll(val, "$VARCO_TOKEN", token)
		val = replaceAll(val, "${VARCO_TOKEN}", token)
		val = replaceAll(val, "$VARCO_URL", baseURL)
		val = replaceAll(val, "${VARCO_URL}", baseURL)
		if proxyURL != "" {
			val = replaceAll(val, "$VARCO_PROXY_URL", proxyURL)
			val = replaceAll(val, "${VARCO_PROXY_URL}", proxyURL)
		}
		env[k] = val
	}

	return Created{
		Info: Info{
			ID:        s.ID,
			Label:     s.Label,
			Policy:    s.Policy.Name,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		},
		Token: token,
		Env:   env,
	}, nil
}

func buildProxyEnv(baseURL, token string) (proxyURL, noProxy string) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", ""
	}
	u.User = url.UserPassword("varco", token)
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""

	noProxyHosts := []string{"localhost", "127.0.0.1", "::1"}
	if h := strings.ToLower(u.Hostname()); h != "" && h != "localhost" && h != "127.0.0.1" && h != "::1" {
		noProxyHosts = append(noProxyHosts, h)
	}
	return u.String(), strings.Join(noProxyHosts, ",")
}

func (m *Manager) AttachCleanup(id string, sshSock string, cleanup func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byID[id]
	if !ok {
		if cleanup != nil {
			cleanup()
		}
		return
	}
	if sshSock != "" {
		s.SSHAuthSock = sshSock
	}
	if cleanup != nil {
		s.cleanups = append(s.cleanups, cleanup)
	}
}

func (m *Manager) IsActive(id string) (*Session, bool) {
	m.mu.Lock()
	s, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return nil, false
	}
	if s.revoked || !m.now().Before(s.ExpiresAt) {
		cleanups := m.removeLocked(s)
		m.mu.Unlock()
		runCleanups(cleanups)
		return nil, false
	}
	m.mu.Unlock()
	return s, true
}

func (m *Manager) Authenticate(token string) (*Session, string, bool) {
	if token == "" || len(token) < len(TokenPrefix)+16 {
		return nil, "missing_or_invalid_token", false
	}
	hash := sha256.Sum256([]byte(token))

	m.mu.Lock()
	s, ok := m.byHash[hash]
	if !ok {
		m.mu.Unlock()
		return nil, "unknown_session", false
	}
	if subtle.ConstantTimeCompare(s.tokenHash[:], hash[:]) != 1 {
		m.mu.Unlock()
		return nil, "unknown_session", false
	}
	if s.revoked {
		m.mu.Unlock()
		return nil, "session_revoked", false
	}
	now := m.now()
	if !now.Before(s.ExpiresAt) {
		cleanups := m.removeLocked(s)
		m.mu.Unlock()
		runCleanups(cleanups)
		return nil, "session_expired", false
	}
	if limit := s.Policy.RateLimitRPM; limit > 0 {
		cutoff := now.Add(-time.Minute)
		keep := s.reqTimes[:0]
		for _, ts := range s.reqTimes {
			if ts.After(cutoff) {
				keep = append(keep, ts)
			}
		}
		if len(keep) >= limit {
			s.reqTimes = keep
			m.mu.Unlock()
			return s, "rate_limit_exceeded", false
		}
		s.reqTimes = append(keep, now)
	}
	m.mu.Unlock()
	return s, "", true
}

func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	s, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	s.revoked = true
	cleanups := m.removeLocked(s)
	m.mu.Unlock()
	runCleanups(cleanups)
	return nil
}

func (m *Manager) RevokeAll() int {
	m.mu.Lock()
	var allCleanups []func()
	count := 0
	for _, s := range m.byID {
		s.revoked = true
		allCleanups = append(allCleanups, m.removeLocked(s)...)
		count++
	}
	m.mu.Unlock()
	runCleanups(allCleanups)
	return count
}

func (m *Manager) List() []Info {
	m.mu.Lock()
	now := m.now()
	var expiredCleanups []func()
	out := make([]Info, 0, len(m.byID))
	for _, s := range m.byID {
		if s.revoked || !now.Before(s.ExpiresAt) {
			expiredCleanups = append(expiredCleanups, m.removeLocked(s)...)
			continue
		}
		out = append(out, Info{
			ID:          s.ID,
			Label:       s.Label,
			Policy:      s.Policy.Name,
			SSHAuthSock: s.SSHAuthSock,
			CreatedAt:   s.CreatedAt,
			ExpiresAt:   s.ExpiresAt,
		})
	}
	m.mu.Unlock()
	runCleanups(expiredCleanups)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (m *Manager) expireIfDue(id string) {
	m.mu.Lock()
	s, ok := m.byID[id]
	if !ok || m.now().Before(s.ExpiresAt) {
		m.mu.Unlock()
		return
	}
	cleanups := m.removeLocked(s)
	m.mu.Unlock()
	runCleanups(cleanups)
}

func (m *Manager) removeLocked(s *Session) []func() {
	if s.expTimer != nil {
		s.expTimer.Stop()
		s.expTimer = nil
	}
	delete(m.byID, s.ID)
	delete(m.byHash, s.tokenHash)
	cleanups := s.cleanups
	s.cleanups = nil
	return cleanups
}

func runCleanups(cleanups []func()) {
	for _, fn := range cleanups {
		if fn != nil {
			fn()
		}
	}
}

func replaceAll(s, old, newVal string) string {
	if len(old) == 0 {
		return s
	}
	out := s
	for i := 0; i <= len(out)-len(old); {
		if out[i:i+len(old)] == old {
			out = out[:i] + newVal + out[i+len(old):]
			i += len(newVal)
		} else {
			i++
		}
	}
	return out
}
