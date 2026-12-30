package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
)

const (
	vaultVersion = 1
	vaultInfo    = "varco-vault-v1"
	saltSize     = 32
	nonceSize    = 12
)

var (
	ErrNotFound    = errors.New("secret not found")
	ErrInvalidName = errors.New("invalid secret name")
	ErrWrongKind   = errors.New("unexpected credential kind")
	validNameRE    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// Secret wraps sensitive string material so it is never accidentally printed or JSON-encoded.
type Secret struct {
	raw string
}

func NewSecret(raw string) Secret {
	return Secret{raw: raw}
}

func (s Secret) Expose() string {
	return s.raw
}

func (s Secret) Empty() bool {
	return s.raw == ""
}

func (s Secret) String() string {
	return "[REDACTED]"
}

func (s Secret) GoString() string {
	return "vault.Secret([REDACTED])"
}

func (s Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

type Kind string

const (
	KindStatic    Kind = "static"
	KindOAuth     Kind = "oauth"
	KindSSHKey    Kind = "ssh_key"
	KindGitHubApp Kind = "github_app"
	KindAWSRole   Kind = "aws_role"
)

type EntryMeta struct {
	Name      string    `json:"name"`
	Kind      Kind      `json:"kind"`
	Summary   string    `json:"summary,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type OAuthCredential struct {
	Provider  string
	ClientID  string
	TokenURL  string
	RevokeURL string
	Resource  string
	Access    Secret
	Refresh   Secret
	ExpiresAt time.Time
	Scopes    []string
}

type SSHKeyCredential struct {
	PrivateKeyPEM Secret
	Fingerprint   string
}

type GitHubAppCredential struct {
	AppID          string
	InstallationID string
	PrivateKeyPEM  Secret
	APIBaseURL     string
}

type AWSRoleCredential struct {
	AccessKeyID     Secret
	SecretAccessKey Secret
	SessionToken    Secret
	RoleARN         string
	Region          string
	Endpoint        string
}

type storedOAuth struct {
	Provider  string    `json:"provider"`
	ClientID  string    `json:"client_id"`
	TokenURL  string    `json:"token_url,omitempty"`
	RevokeURL string    `json:"revoke_url,omitempty"`
	Resource  string    `json:"resource,omitempty"`
	Access    string    `json:"access"`
	Refresh   string    `json:"refresh"`
	ExpiresAt time.Time `json:"expires_at"`
	Scopes    []string  `json:"scopes,omitempty"`
}

type storedGitHubApp struct {
	AppID          string `json:"app_id"`
	InstallationID string `json:"installation_id"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	APIBaseURL     string `json:"api_base_url,omitempty"`
}

type storedAWSRole struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	RoleARN         string `json:"role_arn"`
	Region          string `json:"region"`
	Endpoint        string `json:"endpoint,omitempty"`
}

type storedEntry struct {
	Name        string           `json:"name"`
	Kind        Kind             `json:"kind"`
	Summary     string           `json:"summary,omitempty"`
	Value       string           `json:"value,omitempty"`
	Fingerprint string           `json:"fingerprint,omitempty"`
	OAuth       *storedOAuth     `json:"oauth,omitempty"`
	GitHubApp   *storedGitHubApp `json:"github_app,omitempty"`
	AWSRole     *storedAWSRole   `json:"aws_role,omitempty"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

type payload struct {
	Version      int                    `json:"version"`
	HostID       string                 `json:"host_id"`
	Entries      map[string]storedEntry `json:"entries"`
	OAuthClients map[string]string      `json:"oauth_clients,omitempty"`
}

type envelope struct {
	Version    int    `json:"version"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type Store struct {
	mu           sync.RWMutex
	path         string
	kek          []byte
	hostID       string
	entries      map[string]storedEntry
	oauthClients map[string]string
}

func Open(path string, provider keychain.KeyProvider) (*Store, error) {
	if path == "" {
		return nil, errors.New("vault path is required")
	}
	if provider == nil {
		return nil, errors.New("key provider is required")
	}

	kek, err := provider.LoadOrCreateKEK()
	if err != nil {
		return nil, fmt.Errorf("load vault kek: %w", err)
	}
	if len(kek) != keychain.KEKSize {
		clear(kek)
		return nil, fmt.Errorf("invalid kek size %d", len(kek))
	}

	s := &Store{
		path:         path,
		kek:          kek,
		entries:      make(map[string]storedEntry),
		oauthClients: make(map[string]string),
	}

	if err := s.load(); err != nil {
		clear(s.kek)
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.kek)
	s.kek = nil
	s.entries = nil
	s.oauthClients = nil
}

func (s *Store) HostID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hostID
}

func (s *Store) OAuthClients() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.oauthClients) == 0 {
		return nil
	}
	out := make(map[string]string, len(s.oauthClients))
	for k, v := range s.oauthClients {
		out[k] = v
	}
	return out
}

func (s *Store) SetStatic(name string, value Secret) error {
	if !validNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if value.Empty() {
		return errors.New("secret value cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	created := now
	if prev, ok := s.entries[name]; ok {
		created = prev.CreatedAt
	}
	s.entries[name] = storedEntry{
		Name:      name,
		Kind:      KindStatic,
		Value:     value.Expose(),
		CreatedAt: created,
		UpdatedAt: now,
	}
	return s.saveLocked()
}

func (s *Store) SetOAuth(name string, cred OAuthCredential) error {
	if !validNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if cred.Provider != "openai" {
		return fmt.Errorf("unsupported oauth provider %q (only openai is permitted)", cred.Provider)
	}
	if cred.ClientID == "" || cred.Access.Empty() || cred.Refresh.Empty() {
		return errors.New("oauth credential requires client_id, access token, and refresh token")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	created := now
	if prev, ok := s.entries[name]; ok {
		created = prev.CreatedAt
	}
	scopes := make([]string, len(cred.Scopes))
	copy(scopes, cred.Scopes)
	s.entries[name] = storedEntry{
		Name:    name,
		Kind:    KindOAuth,
		Summary: "provider=" + cred.Provider,
		OAuth: &storedOAuth{
			Provider:  cred.Provider,
			ClientID:  cred.ClientID,
			TokenURL:  cred.TokenURL,
			RevokeURL: cred.RevokeURL,
			Resource:  cred.Resource,
			Access:    cred.Access.Expose(),
			Refresh:   cred.Refresh.Expose(),
			ExpiresAt: cred.ExpiresAt.UTC(),
			Scopes:    scopes,
		},
		CreatedAt: created,
		UpdatedAt: now,
	}
	s.oauthClients[name] = cred.ClientID
	return s.saveLocked()
}

func (s *Store) GetOAuth(name string) (OAuthCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.entries[name]
	if !ok {
		return OAuthCredential{}, ErrNotFound
	}
	if entry.Kind != KindOAuth || entry.OAuth == nil {
		return OAuthCredential{}, fmt.Errorf("%w: %s is %s", ErrWrongKind, name, entry.Kind)
	}
	scopes := make([]string, len(entry.OAuth.Scopes))
	copy(scopes, entry.OAuth.Scopes)
	return OAuthCredential{
		Provider:  entry.OAuth.Provider,
		ClientID:  entry.OAuth.ClientID,
		TokenURL:  entry.OAuth.TokenURL,
		RevokeURL: entry.OAuth.RevokeURL,
		Resource:  entry.OAuth.Resource,
		Access:    NewSecret(entry.OAuth.Access),
		Refresh:   NewSecret(entry.OAuth.Refresh),
		ExpiresAt: entry.OAuth.ExpiresAt,
		Scopes:    scopes,
	}, nil
}

func (s *Store) SetSSHKey(name string, cred SSHKeyCredential) error {
	if !validNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if cred.PrivateKeyPEM.Empty() || cred.Fingerprint == "" {
		return errors.New("ssh key credential requires private key and fingerprint")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	created := now
	if prev, ok := s.entries[name]; ok {
		created = prev.CreatedAt
	}
	s.entries[name] = storedEntry{
		Name:        name,
		Kind:        KindSSHKey,
		Summary:     cred.Fingerprint,
		Value:       cred.PrivateKeyPEM.Expose(),
		Fingerprint: cred.Fingerprint,
		CreatedAt:   created,
		UpdatedAt:   now,
	}
	return s.saveLocked()
}

func (s *Store) GetSSHKey(name string) (SSHKeyCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.entries[name]
	if !ok {
		return SSHKeyCredential{}, ErrNotFound
	}
	if entry.Kind != KindSSHKey {
		return SSHKeyCredential{}, fmt.Errorf("%w: %s is %s", ErrWrongKind, name, entry.Kind)
	}
	return SSHKeyCredential{
		PrivateKeyPEM: NewSecret(entry.Value),
		Fingerprint:   entry.Fingerprint,
	}, nil
}

func (s *Store) SetGitHubApp(name string, cred GitHubAppCredential) error {
	if !validNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if cred.AppID == "" || cred.InstallationID == "" || cred.PrivateKeyPEM.Empty() {
		return errors.New("github app credential requires app_id, installation_id, and private_key_pem")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	created := now
	if prev, ok := s.entries[name]; ok {
		created = prev.CreatedAt
	}
	s.entries[name] = storedEntry{
		Name:    name,
		Kind:    KindGitHubApp,
		Summary: fmt.Sprintf("app=%s install=%s", cred.AppID, cred.InstallationID),
		GitHubApp: &storedGitHubApp{
			AppID:          cred.AppID,
			InstallationID: cred.InstallationID,
			PrivateKeyPEM:  cred.PrivateKeyPEM.Expose(),
			APIBaseURL:     cred.APIBaseURL,
		},
		CreatedAt: created,
		UpdatedAt: now,
	}
	return s.saveLocked()
}

func (s *Store) GetGitHubApp(name string) (GitHubAppCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.entries[name]
	if !ok {
		return GitHubAppCredential{}, ErrNotFound
	}
	if entry.Kind != KindGitHubApp || entry.GitHubApp == nil {
		return GitHubAppCredential{}, fmt.Errorf("%w: %s is %s", ErrWrongKind, name, entry.Kind)
	}
	return GitHubAppCredential{
		AppID:          entry.GitHubApp.AppID,
		InstallationID: entry.GitHubApp.InstallationID,
		PrivateKeyPEM:  NewSecret(entry.GitHubApp.PrivateKeyPEM),
		APIBaseURL:     entry.GitHubApp.APIBaseURL,
	}, nil
}

func (s *Store) SetAWSRole(name string, cred AWSRoleCredential) error {
	if !validNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if cred.AccessKeyID.Empty() || cred.SecretAccessKey.Empty() || cred.RoleARN == "" || cred.Region == "" {
		return errors.New("aws role credential requires access_key_id, secret_access_key, role_arn, and region")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	created := now
	if prev, ok := s.entries[name]; ok {
		created = prev.CreatedAt
	}
	s.entries[name] = storedEntry{
		Name:    name,
		Kind:    KindAWSRole,
		Summary: fmt.Sprintf("region=%s role=%s", cred.Region, cred.RoleARN),
		AWSRole: &storedAWSRole{
			AccessKeyID:     cred.AccessKeyID.Expose(),
			SecretAccessKey: cred.SecretAccessKey.Expose(),
			SessionToken:    cred.SessionToken.Expose(),
			RoleARN:         cred.RoleARN,
			Region:          cred.Region,
			Endpoint:        cred.Endpoint,
		},
		CreatedAt: created,
		UpdatedAt: now,
	}
	return s.saveLocked()
}

func (s *Store) GetAWSRole(name string) (AWSRoleCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.entries[name]
	if !ok {
		return AWSRoleCredential{}, ErrNotFound
	}
	if entry.Kind != KindAWSRole || entry.AWSRole == nil {
		return AWSRoleCredential{}, fmt.Errorf("%w: %s is %s", ErrWrongKind, name, entry.Kind)
	}
	return AWSRoleCredential{
		AccessKeyID:     NewSecret(entry.AWSRole.AccessKeyID),
		SecretAccessKey: NewSecret(entry.AWSRole.SecretAccessKey),
		SessionToken:    NewSecret(entry.AWSRole.SessionToken),
		RoleARN:         entry.AWSRole.RoleARN,
		Region:          entry.AWSRole.Region,
		Endpoint:        entry.AWSRole.Endpoint,
	}, nil
}

func (s *Store) Get(name string) (Secret, Kind, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.entries[name]
	if !ok {
		return Secret{}, "", ErrNotFound
	}
	if entry.Kind == KindOAuth && entry.OAuth != nil {
		return NewSecret(entry.OAuth.Access), entry.Kind, nil
	}
	return NewSecret(entry.Value), entry.Kind, nil
}

func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.entries[name]; !ok {
		return ErrNotFound
	}
	delete(s.entries, name)
	return s.saveLocked()
}

func (s *Store) List() []EntryMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]EntryMeta, 0, len(s.entries))
	for _, entry := range s.entries {
		out = append(out, EntryMeta{
			Name:      entry.Name,
			Kind:      entry.Kind,
			Summary:   entry.Summary,
			CreatedAt: entry.CreatedAt,
			UpdatedAt: entry.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		s.hostID = id
		return nil
	}
	if err != nil {
		return fmt.Errorf("read vault: %w", err)
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode vault envelope: %w", err)
	}
	if env.Version != vaultVersion {
		return fmt.Errorf("unsupported vault version %d", env.Version)
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != saltSize {
		return errors.New("corrupt vault salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return errors.New("corrupt vault nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return errors.New("corrupt vault ciphertext")
	}

	derived, err := hkdf.Key(sha256.New, s.kek, salt, vaultInfo, 32)
	if err != nil {
		return fmt.Errorf("derive vault key: %w", err)
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(vaultInfo))
	if err != nil {
		return fmt.Errorf("decrypt vault: %w", err)
	}
	defer clear(plaintext)

	var p payload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return fmt.Errorf("decode vault payload: %w", err)
	}
	if p.Version != vaultVersion {
		return fmt.Errorf("unsupported vault payload version %d", p.Version)
	}
	if p.HostID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		p.HostID = id
	}
	if p.Entries == nil {
		p.Entries = make(map[string]storedEntry)
	}
	if p.OAuthClients == nil {
		p.OAuthClients = make(map[string]string)
	}
	for name, entry := range p.Entries {
		if entry.Kind == KindOAuth && entry.OAuth != nil && entry.OAuth.ClientID != "" {
			if _, ok := p.OAuthClients[name]; !ok {
				p.OAuthClients[name] = entry.OAuth.ClientID
			}
		}
	}
	s.hostID = p.HostID
	s.entries = p.Entries
	s.oauthClients = p.OAuthClients
	return nil
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	p := payload{
		Version:      vaultVersion,
		HostID:       s.hostID,
		Entries:      s.entries,
		OAuthClients: s.oauthClients,
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode vault payload: %w", err)
	}
	defer clear(plaintext)

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("generate vault salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate vault nonce: %w", err)
	}

	derived, err := hkdf.Key(sha256.New, s.kek, salt, vaultInfo, 32)
	if err != nil {
		return fmt.Errorf("derive vault key: %w", err)
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init gcm: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(vaultInfo))

	env := envelope{
		Version:    vaultVersion,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("encode vault envelope: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp vault file: %w", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp vault file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp vault file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp vault file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp vault file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("publish vault file: %w", err)
	}
	renamed = true
	return nil
}

func newUUIDv4() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate host uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
