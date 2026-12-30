package sshagent

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

const SessionBindExtension = "session-bind@openssh.com"

var ErrReadOnlyAgent = errors.New("varco ssh agent is read-only")

func ParseAndFingerprint(pemBytes []byte) (string, error) {
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return "", fmt.Errorf("parse ssh private key: %w", err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// ParseHostKeyAllowlist normalizes entries that may be either "SHA256:..." fingerprints
// or full OpenSSH authorized_keys / known_hosts public key strings.
func ParseHostKeyAllowlist(entries []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "SHA256:") {
			out[trimmed] = struct{}{}
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			return nil, fmt.Errorf("invalid allowed_host_keys entry %q: %w", raw, err)
		}
		out[ssh.FingerprintSHA256(pub)] = struct{}{}
	}
	return out, nil
}

type SessionAgent struct {
	socketPath     string
	ln             net.Listener
	sessionID      string
	policyName     string
	grant          *policy.SSHGrant
	allowedHostFPs map[string]struct{}
	sessions       *session.Manager
	vault          *vault.Store
	audit          *audit.Logger

	mu     sync.Mutex
	closed bool
}

func StartSessionAgent(
	stateDir string,
	sessionID string,
	policyName string,
	grant *policy.SSHGrant,
	sessions *session.Manager,
	store *vault.Store,
	auditLog *audit.Logger,
) (*SessionAgent, error) {
	if grant == nil {
		return nil, errors.New("ssh grant is required")
	}
	allowedHostFPs, err := ParseHostKeyAllowlist(grant.AllowedHostKeys)
	if err != nil {
		return nil, err
	}

	sockPath := filepath.Join(stateDir, fmt.Sprintf("ssh-%s.sock", sessionID))
	if len(sockPath) >= 104 {
		return nil, fmt.Errorf("ssh agent socket path exceeds macOS 104-byte limit: %s", sockPath)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen ssh agent socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod ssh agent socket: %w", err)
	}

	sa := &SessionAgent{
		socketPath:     sockPath,
		ln:             ln,
		sessionID:      sessionID,
		policyName:     policyName,
		grant:          grant,
		allowedHostFPs: allowedHostFPs,
		sessions:       sessions,
		vault:          store,
		audit:          auditLog,
	}

	go sa.acceptLoop()
	return sa, nil
}

func (sa *SessionAgent) SocketPath() string {
	return sa.socketPath
}

func (sa *SessionAgent) Close() {
	sa.mu.Lock()
	if sa.closed {
		sa.mu.Unlock()
		return
	}
	sa.closed = true
	sa.mu.Unlock()

	_ = sa.ln.Close()
	_ = os.Remove(sa.socketPath)
}

func (sa *SessionAgent) acceptLoop() {
	for {
		conn, err := sa.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			ca := &connAgent{parent: sa}
			_ = agent.ServeAgent(ca, c)
		}(conn)
	}
}

func (sa *SessionAgent) loadSigners() ([]ssh.Signer, error) {
	signers := make([]ssh.Signer, 0, len(sa.grant.Keys))
	for _, keyName := range sa.grant.Keys {
		cred, err := sa.vault.GetSSHKey(keyName)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey([]byte(cred.PrivateKeyPEM.Expose()))
		if err != nil {
			return nil, fmt.Errorf("parse ssh key %q: %w", keyName, err)
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

// connAgent holds per-connection session-bind state so one SSH connection cannot
// reuse another connection's host-key binding.
type connAgent struct {
	parent       *SessionAgent
	mu           sync.Mutex
	boundHostFPs []string
}

func (c *connAgent) List() ([]*agent.Key, error) {
	if _, active := c.parent.sessions.IsActive(c.parent.sessionID); !active {
		return nil, errors.New("session inactive or revoked")
	}
	signers, err := c.parent.loadSigners()
	if err != nil {
		return nil, err
	}
	keys := make([]*agent.Key, 0, len(signers))
	for i, s := range signers {
		pub := s.PublicKey()
		keys = append(keys, &agent.Key{
			Format:  pub.Type(),
			Blob:    pub.Marshal(),
			Comment: "varco:" + c.parent.grant.Keys[i],
		})
	}
	return keys, nil
}

func (c *connAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *connAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	start := time.Now()
	keyFP := ssh.FingerprintSHA256(key)

	if _, active := c.parent.sessions.IsActive(c.parent.sessionID); !active {
		c.record(audit.DecisionDeny, keyFP, "session_inactive", start)
		return nil, errors.New("session inactive or revoked")
	}

	c.mu.Lock()
	bound := make([]string, len(c.boundHostFPs))
	copy(bound, c.boundHostFPs)
	c.mu.Unlock()

	target := "unbound"
	if len(bound) > 0 {
		target = bound[len(bound)-1]
	}

	if len(bound) == 0 {
		if !c.parent.grant.AllowUnbound {
			c.record(audit.DecisionDeny, target, "ssh_session_unbound", start)
			return nil, errors.New("ssh signing denied: connection is not bound to an allowed host key via session-bind@openssh.com")
		}
	} else {
		for _, fp := range bound {
			if _, ok := c.parent.allowedHostFPs[fp]; !ok {
				c.record(audit.DecisionDeny, fp, "ssh_host_not_allowed", start)
				return nil, fmt.Errorf("ssh signing denied: host key %s is not in allowed_host_keys", fp)
			}
		}
	}

	signers, err := c.parent.loadSigners()
	if err != nil {
		c.record(audit.DecisionDeny, target, "ssh_key_load_failed", start)
		return nil, err
	}

	wantBlob := key.Marshal()
	var matched ssh.Signer
	for _, s := range signers {
		if bytes.Equal(s.PublicKey().Marshal(), wantBlob) {
			matched = s
			break
		}
	}
	if matched == nil {
		c.record(audit.DecisionDeny, target, "ssh_key_not_allowed", start)
		return nil, errors.New("ssh signing denied: key not granted to session")
	}

	var sig *ssh.Signature
	if algoSigner, ok := matched.(ssh.AlgorithmSigner); ok {
		algo := signatureAlgorithm(matched.PublicKey().Type(), flags)
		sig, err = algoSigner.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = matched.Sign(rand.Reader, data)
	}
	if err != nil {
		c.record(audit.DecisionDeny, target, "ssh_sign_failed", start)
		return nil, err
	}

	c.record(audit.DecisionAllow, target, "", start)
	return sig, nil
}

// Extension implements OpenSSH's session-bind@openssh.com verification.
// Wire format (PROTOCOL.agent):
//
//	string hostkey
//	string session_identifier
//	string signature
//	bool   is_forwarding
func (c *connAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != SessionBindExtension {
		return nil, agent.ErrExtensionUnsupported
	}
	var payload struct {
		HostKey           []byte
		SessionIdentifier []byte
		Signature         []byte
		IsForwarding      bool
	}
	if err := ssh.Unmarshal(contents, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal session-bind: %w", err)
	}
	hostKey, err := ssh.ParsePublicKey(payload.HostKey)
	if err != nil {
		return nil, fmt.Errorf("parse session-bind host key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(payload.Signature, &sig); err != nil {
		return nil, fmt.Errorf("unmarshal session-bind signature: %w", err)
	}
	if err := hostKey.Verify(payload.SessionIdentifier, &sig); err != nil {
		return nil, fmt.Errorf("verify session-bind signature: %w", err)
	}

	fp := ssh.FingerprintSHA256(hostKey)
	c.mu.Lock()
	c.boundHostFPs = append(c.boundHostFPs, fp)
	c.mu.Unlock()
	return nil, nil
}

func (c *connAgent) Add(agent.AddedKey) error       { return ErrReadOnlyAgent }
func (c *connAgent) Remove(ssh.PublicKey) error     { return ErrReadOnlyAgent }
func (c *connAgent) RemoveAll() error               { return ErrReadOnlyAgent }
func (c *connAgent) Lock([]byte) error              { return ErrReadOnlyAgent }
func (c *connAgent) Unlock([]byte) error            { return ErrReadOnlyAgent }
func (c *connAgent) Signers() ([]ssh.Signer, error) { return nil, ErrReadOnlyAgent }

func (c *connAgent) record(dec audit.Decision, target, reason string, start time.Time) {
	if c.parent.audit == nil {
		return
	}
	_ = c.parent.audit.Record(audit.Event{
		SessionID: c.parent.sessionID,
		Policy:    c.parent.policyName,
		Adapter:   "ssh",
		Route:     "agent",
		Method:    "SIGN",
		Target:    target,
		Decision:  dec,
		Reason:    reason,
		LatencyMS: time.Since(start).Milliseconds(),
	})
}

func signatureAlgorithm(keyType string, flags agent.SignatureFlags) string {
	if keyType == ssh.KeyAlgoRSA {
		if flags&agent.SignatureFlagRsaSha512 != 0 {
			return ssh.KeyAlgoRSASHA512
		}
		if flags&agent.SignatureFlagRsaSha256 != 0 {
			return ssh.KeyAlgoRSASHA256
		}
	}
	return keyType
}

// BuildSessionBindPayload constructs a valid OpenSSH session-bind@openssh.com payload
// signed by hostSigner over sessionID (useful for testing and client tooling).
func BuildSessionBindPayload(hostSigner ssh.Signer, sessionID []byte, isForwarding bool) ([]byte, error) {
	sig, err := hostSigner.Sign(rand.Reader, sessionID)
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(struct {
		HostKey           []byte
		SessionIdentifier []byte
		Signature         []byte
		IsForwarding      bool
	}{
		HostKey:           hostSigner.PublicKey().Marshal(),
		SessionIdentifier: sessionID,
		Signature:         ssh.Marshal(sig),
		IsForwarding:      isForwarding,
	}), nil
}

var _ io.Closer = (*connCloser)(nil)

type connCloser struct{}

func (*connCloser) Close() error { return nil }
