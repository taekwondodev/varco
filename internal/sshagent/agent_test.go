package sshagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

func generateTestEd25519(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("parse signer: %v", err)
	}
	return signer, pemBytes
}

func TestScopedSSHAgentSessionBindAndRevocation(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vrc-ssh-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	userSigner, userPEM := generateTestEd25519(t)
	allowedHostSigner, _ := generateTestEd25519(t)
	rogueHostSigner, _ := generateTestEd25519(t)

	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()

	userFP, err := ParseAndFingerprint(userPEM)
	if err != nil {
		t.Fatalf("ParseAndFingerprint: %v", err)
	}
	if err := store.SetSSHKey("gh-ed25519", vault.SSHKeyCredential{
		PrivateKeyPEM: vault.NewSecret(string(userPEM)),
		Fingerprint:   userFP,
	}); err != nil {
		t.Fatalf("SetSSHKey: %v", err)
	}

	allowedHostFP := ssh.FingerprintSHA256(allowedHostSigner.PublicKey())
	pol, err := policy.Parse([]byte(`{
		"name": "ssh-only",
		"ssh": {
			"keys": ["gh-ed25519"],
			"allowed_host_keys": ["` + allowedHostFP + `"]
		}
	}`))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}

	sessMgr := session.NewManager()
	created, err := sessMgr.Create(pol, time.Hour, "git", "http://127.0.0.1:7420")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	auditLog := audit.NewLogger(filepath.Join(dir, "audit.jsonl"))
	sa, err := StartSessionAgent(dir, created.Info.ID, pol.Name, pol.SSH, sessMgr, store, auditLog)
	if err != nil {
		t.Fatalf("StartSessionAgent: %v", err)
	}
	sessMgr.AttachCleanup(created.Info.ID, sa.SocketPath(), sa.Close)

	info, err := os.Stat(sa.SocketPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ssh socket perms = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// 1. Unbound connection lists allowed key, rejects mutations, and denies signing.
	conn1, err := net.Dial("unix", sa.SocketPath())
	if err != nil {
		t.Fatalf("dial ssh sock: %v", err)
	}
	defer conn1.Close()
	c1 := agent.NewClient(conn1)

	keys, err := c1.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List() = %d keys (err=%v), want 1", len(keys), err)
	}
	if err := c1.RemoveAll(); err == nil {
		t.Fatal("expected read-only agent to reject RemoveAll")
	}
	if _, err := c1.Sign(userSigner.PublicKey(), []byte("challenge")); err == nil {
		t.Fatal("expected unbound signing to be denied")
	}

	// 2. Connection bound to rogue host key must be denied.
	conn2, err := net.Dial("unix", sa.SocketPath())
	if err != nil {
		t.Fatalf("dial ssh sock 2: %v", err)
	}
	defer conn2.Close()
	c2 := agent.NewClient(conn2)

	rogueBind, err := BuildSessionBindPayload(rogueHostSigner, []byte("sess-rogue"), false)
	if err != nil {
		t.Fatalf("build rogue bind: %v", err)
	}
	if _, err := c2.Extension(SessionBindExtension, rogueBind); err != nil {
		t.Fatalf("rogue session-bind extension failed: %v", err)
	}
	if _, err := c2.Sign(userSigner.PublicKey(), []byte("challenge")); err == nil {
		t.Fatal("expected rogue host signing to be denied")
	}

	// 3. Connection bound to allowed host key must sign validly.
	conn3, err := net.Dial("unix", sa.SocketPath())
	if err != nil {
		t.Fatalf("dial ssh sock 3: %v", err)
	}
	defer conn3.Close()
	c3 := agent.NewClient(conn3)

	goodBind, err := BuildSessionBindPayload(allowedHostSigner, []byte("sess-good"), false)
	if err != nil {
		t.Fatalf("build good bind: %v", err)
	}
	if _, err := c3.Extension(SessionBindExtension, goodBind); err != nil {
		t.Fatalf("good session-bind extension failed: %v", err)
	}
	data := []byte("real-ssh-userauth-challenge")
	sig, err := c3.Sign(userSigner.PublicKey(), data)
	if err != nil {
		t.Fatalf("allowed host signing failed: %v", err)
	}
	if err := userSigner.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("returned ssh signature failed verification: %v", err)
	}

	// 4. Revoking session closes and removes the socket.
	if err := sessMgr.Revoke(created.Info.ID); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, err := os.Stat(sa.SocketPath()); !os.IsNotExist(err) {
		t.Fatalf("expected ssh socket unlinked after revoke, got err=%v", err)
	}
}
