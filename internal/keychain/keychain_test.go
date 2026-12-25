package keychain

import (
	"bytes"
	"testing"
)

func TestMemoryProviderLifecycleAndCopyIsolation(t *testing.T) {
	p := NewMemoryProvider(nil)

	k1, err := p.LoadOrCreateKEK()
	if err != nil {
		t.Fatalf("LoadOrCreateKEK 1: %v", err)
	}
	if len(k1) != KEKSize {
		t.Fatalf("KEK length = %d, want %d", len(k1), KEKSize)
	}

	// Mutating returned slice must not alter stored key.
	snapshot := append([]byte(nil), k1...)
	k1[0] ^= 0xff

	k2, err := p.LoadOrCreateKEK()
	if err != nil {
		t.Fatalf("LoadOrCreateKEK 2: %v", err)
	}
	if !bytes.Equal(k2, snapshot) {
		t.Fatal("MemoryProvider returned mutated key instead of an isolated copy")
	}

	if err := p.DeleteKEK(); err != nil {
		t.Fatalf("DeleteKEK: %v", err)
	}
	k3, err := p.LoadOrCreateKEK()
	if err != nil {
		t.Fatalf("LoadOrCreateKEK after delete: %v", err)
	}
	if bytes.Equal(k3, snapshot) {
		t.Fatal("expected a freshly generated KEK after DeleteKEK")
	}

	bad := NewMemoryProvider([]byte("short"))
	if _, err := bad.LoadOrCreateKEK(); err == nil {
		t.Fatal("expected error for invalid KEK length")
	}
}
