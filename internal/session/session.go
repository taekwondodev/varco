package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
)

const TokenPrefix = "vrc_"

var (
	ErrSessionNotFound = errors.New("session not found")
)

type Session struct {
	ID         string
	Label      string
	Policy     *policy.Policy
	CreatedAt  time.Time
	ExpiresAt  time.Time
	tokenHash  [32]byte
	revoked    bool
	reqTimes   []time.Time
}

type Info struct {
	ID        string    `json:"id"`
	Label     string    `json:"label,omitempty"`
	Policy    string    `json:"policy"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Created struct {
	Info  Info              `json:"info"`
	Token string            `json:"token"`
	Env   map[string]string `json:"env,omitempty"`
}

type Manager struct {
	mu       sync.Mutex
	now      func() time.Time
	byID     map[string]*Session
	byHash   map[[32]byte]*Session
}

func NewManager() *Manager {
	return &Manager{
		now:    func() time.Time { return time.Now().UTC() },
		byID:   make(map[string]*Session),
		byHash: make(map[[32]byte]*Session),
	}
}

func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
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
	m.byID[id] = s
	m.byHash[hash] = s

	env := make(map[string]string, len(pol.Env)+2)
	env["VARCO_URL"] = baseURL
	env["VARCO_TOKEN"] = token
	for k, tmpl := range pol.Env {
		val := tmpl
		val = replaceAll(val, "$VARCO_TOKEN", token)
		val = replaceAll(val, "${VARCO_TOKEN}", token)
		val = replaceAll(val, "$VARCO_URL", baseURL)
		val = replaceAll(val, "${VARCO_URL}", baseURL)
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

func (m *Manager) Authenticate(token string) (*Session, string, bool) {
	if token == "" || len(token) < len(TokenPrefix)+16 {
		return nil, "missing_or_invalid_token", false
	}
	hash := sha256.Sum256([]byte(token))

	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.byHash[hash]
	if !ok {
		return nil, "unknown_session", false
	}
	if subtle.ConstantTimeCompare(s.tokenHash[:], hash[:]) != 1 {
		return nil, "unknown_session", false
	}
	if s.revoked {
		return nil, "session_revoked", false
	}
	now := m.now()
	if !now.Before(s.ExpiresAt) {
		delete(m.byID, s.ID)
		delete(m.byHash, s.tokenHash)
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
			return s, "rate_limit_exceeded", false
		}
		s.reqTimes = append(keep, now)
	}
	return s, "", true
}

func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.byID[id]
	if !ok {
		return ErrSessionNotFound
	}
	s.revoked = true
	delete(m.byID, id)
	delete(m.byHash, s.tokenHash)
	return nil
}

func (m *Manager) RevokeAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	count := 0
	for id, s := range m.byID {
		s.revoked = true
		delete(m.byID, id)
		delete(m.byHash, s.tokenHash)
		count++
	}
	return count
}

func (m *Manager) List() []Info {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	out := make([]Info, 0, len(m.byID))
	for id, s := range m.byID {
		if s.revoked || !now.Before(s.ExpiresAt) {
			delete(m.byID, id)
			delete(m.byHash, s.tokenHash)
			continue
		}
		out = append(out, Info{
			ID:        s.ID,
			Label:     s.Label,
			Policy:    s.Policy.Name,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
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
