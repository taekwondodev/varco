package vault

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/taekwondodev/varco/internal/keychain"
)

func TestSecretRedaction(t *testing.T) {
	raw := "sk-super-secret-value-12345"
	s := NewSecret(raw)

	if s.Expose() != raw {
		t.Fatalf("Expose() mismatch")
	}
	for label, rendered := range map[string]string{
		"String":   s.String(),
		"GoString": s.GoString(),
		//lint:ignore S1025 deliberately exercises fmt's %s path, not String() directly
		"%s":  fmt.Sprintf("%s", s),
		"%v":  fmt.Sprintf("%v", s),
		"%#v": fmt.Sprintf("%#v", s),
	} {
		if strings.Contains(rendered, raw) {
			t.Fatalf("%s leaked raw secret: %q", label, rendered)
		}
	}

	b, err := json.Marshal(struct {
		S Secret `json:"s"`
	}{S: s})
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if strings.Contains(string(b), raw) {
		t.Fatalf("json.Marshal leaked raw secret: %s", string(b))
	}
}

func TestVaultRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	kp := keychain.NewMemoryProvider(nil)

	store, err := Open(vaultPath, kp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	hostID := store.HostID()
	if hostID == "" {
		t.Fatal("expected non-empty host ID")
	}

	rawVal := "sk-live-secret-999"
	if err := store.SetStatic("openai-api", NewSecret(rawVal)); err != nil {
		t.Fatalf("SetStatic failed: %v", err)
	}
	store.Close()

	info, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatalf("stat vault file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault file perms = %o, want 0600", perm)
	}

	onDisk, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault file: %v", err)
	}
	if strings.Contains(string(onDisk), rawVal) {
		t.Fatal("vault file on disk contains plaintext secret")
	}

	reopened, err := Open(vaultPath, kp)
	if err != nil {
		t.Fatalf("reopen vault failed: %v", err)
	}
	defer reopened.Close()

	if reopened.HostID() != hostID {
		t.Fatalf("host ID changed across reopen: got %q, want %q", reopened.HostID(), hostID)
	}
	got, kind, err := reopened.Get("openai-api")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if kind != KindStatic || got.Expose() != rawVal {
		t.Fatalf("unexpected secret result: kind=%q match=%v", kind, got.Expose() == rawVal)
	}
	if metas := reopened.List(); len(metas) != 1 || metas[0].Name != "openai-api" {
		t.Fatalf("unexpected List(): %+v", metas)
	}

	if err := reopened.Delete("openai-api"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, _, err := reopened.Get("openai-api"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestVaultTamperAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	kp := keychain.NewMemoryProvider(nil)

	store, err := Open(vaultPath, kp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if err := store.SetStatic("linear", NewSecret("lin_api_secret")); err != nil {
		t.Fatalf("SetStatic failed: %v", err)
	}
	store.Close()

	// Wrong KEK must fail decryption.
	wrongKP := keychain.NewMemoryProvider(nil)
	if _, err := Open(vaultPath, wrongKP); err == nil {
		t.Fatal("expected Open with wrong KEK to fail")
	}

	// Tampering with ciphertext must fail AEAD authentication.
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	ct[0] ^= 0xff
	env.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	tampered, _ := json.Marshal(env)
	if err := os.WriteFile(vaultPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered vault: %v", err)
	}

	if _, err := Open(vaultPath, kp); err == nil {
		t.Fatal("expected Open on tampered ciphertext to fail")
	}
}
