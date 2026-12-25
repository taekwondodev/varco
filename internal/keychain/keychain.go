package keychain

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

const (
	KEKSize        = 32
	DefaultService = "com.taekwondodev.varco"
	DefaultAccount = "vault-kek"
)

var ErrKeyNotFound = errors.New("keychain key not found")

type KeyProvider interface {
	LoadOrCreateKEK() ([]byte, error)
	DeleteKEK() error
}

func generateKEK() ([]byte, error) {
	key := make([]byte, KEKSize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate kek: %w", err)
	}
	return key, nil
}

type MemoryProvider struct {
	mu  sync.Mutex
	key []byte
}

func NewMemoryProvider(initial []byte) *MemoryProvider {
	var cp []byte
	if len(initial) > 0 {
		cp = make([]byte, len(initial))
		copy(cp, initial)
	}
	return &MemoryProvider{key: cp}
}

func (m *MemoryProvider) LoadOrCreateKEK() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.key) == 0 {
		k, err := generateKEK()
		if err != nil {
			return nil, err
		}
		m.key = k
	}
	if len(m.key) != KEKSize {
		return nil, fmt.Errorf("invalid kek size: got %d, want %d", len(m.key), KEKSize)
	}
	out := make([]byte, KEKSize)
	copy(out, m.key)
	return out, nil
}

func (m *MemoryProvider) DeleteKEK() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.key)
	m.key = nil
	return nil
}
