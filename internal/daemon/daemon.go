package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/awssts"
	"github.com/taekwondodev/varco/internal/github"
	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/mcpbridge"
	"github.com/taekwondodev/varco/internal/oauth"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/proxy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/sshagent"
	"github.com/taekwondodev/varco/internal/tailscale"
	"github.com/taekwondodev/varco/internal/vault"
)

const DefaultDataAddr = "127.0.0.1:7420"

type Config struct {
	StateDir        string
	ConfigDir       string
	DataAddr        string
	AdminSocket     string
	KeyProvider     keychain.KeyProvider
	TailscaleSocket string
	TailscaleAllow  []string
	HTTPClient      *http.Client
}

func DefaultPaths() (stateDir, configDir string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("resolve home directory: %w", err)
	}
	stateDir = os.Getenv("VARCO_STATE_DIR")
	if stateDir == "" {
		stateDir = filepath.Join(home, ".local", "state", "varco")
	}
	configDir = os.Getenv("VARCO_CONFIG_DIR")
	if configDir == "" {
		configDir = filepath.Join(home, ".config", "varco")
	}
	return stateDir, configDir, nil
}

type Status struct {
	PID            int               `json:"pid"`
	DataURL        string            `json:"data_url"`
	AdminSocket    string            `json:"admin_socket"`
	HostID         string            `json:"host_id"`
	ActiveSessions int               `json:"active_sessions"`
	SecretsCount   int               `json:"secrets_count"`
	Policies       []string          `json:"policies"`
	TailscaleAllow []string          `json:"tailscale_allow,omitempty"`
	OAuthClients   map[string]string `json:"oauth_clients,omitempty"`
}

type CheckIssue struct {
	Policy  string `json:"policy"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

type CheckReport struct {
	OK              bool         `json:"ok"`
	PoliciesChecked int          `json:"policies_checked"`
	Issues          []CheckIssue `json:"issues,omitempty"`
}

type Daemon struct {
	cfg          Config
	vault        *vault.Store
	policies     *policy.Loader
	sessions     *session.Manager
	audit        *audit.Logger
	oauth        *oauth.Refresher
	mcpBridge    *mcpbridge.Manager
	ghBroker     *github.Broker
	awsBroker    *awssts.Broker
	adminSrv     *http.Server
	dataSrv      *http.Server
	proxy        *proxy.Handler
	adminLn      net.Listener
	dataLn       net.Listener
	dataURL      string
	done         chan struct{}
	shutdownOnce sync.Once
}

func Start(cfg Config) (*Daemon, error) {
	if cfg.StateDir == "" || cfg.ConfigDir == "" {
		defState, defConfig, err := DefaultPaths()
		if err != nil {
			return nil, err
		}
		if cfg.StateDir == "" {
			cfg.StateDir = defState
		}
		if cfg.ConfigDir == "" {
			cfg.ConfigDir = defConfig
		}
	}
	if cfg.DataAddr == "" {
		if envAddr := os.Getenv("VARCO_ADDR"); envAddr != "" {
			cfg.DataAddr = envAddr
		} else {
			cfg.DataAddr = DefaultDataAddr
		}
	}
	if cfg.AdminSocket == "" {
		cfg.AdminSocket = filepath.Join(cfg.StateDir, "admin.sock")
	}
	if cfg.KeyProvider == nil {
		cfg.KeyProvider = keychain.NewDefaultProvider()
	}

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	store, err := vault.Open(filepath.Join(cfg.StateDir, "vault.enc"), cfg.KeyProvider)
	if err != nil {
		return nil, err
	}

	if len(cfg.AdminSocket) >= 104 {
		store.Close()
		return nil, fmt.Errorf("admin socket path too long for macOS unix socket (%d >= 104 bytes): %s", len(cfg.AdminSocket), cfg.AdminSocket)
	}
	if isSocketAlive(cfg.AdminSocket) {
		store.Close()
		return nil, fmt.Errorf("varco daemon is already running on %s", cfg.AdminSocket)
	}
	_ = os.Remove(cfg.AdminSocket)
	cleanupOrphanSSHSockets(cfg.StateDir)

	adminLn, err := net.Listen("unix", cfg.AdminSocket)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("listen admin socket: %w", err)
	}
	if err := os.Chmod(cfg.AdminSocket, 0o600); err != nil {
		_ = adminLn.Close()
		_ = os.Remove(cfg.AdminSocket)
		store.Close()
		return nil, fmt.Errorf("chmod admin socket: %w", err)
	}

	dataLn, err := net.Listen("tcp", cfg.DataAddr)
	if err != nil {
		_ = adminLn.Close()
		_ = os.Remove(cfg.AdminSocket)
		store.Close()
		return nil, fmt.Errorf("listen data plane %s: %w", cfg.DataAddr, err)
	}

	polLoader := &policy.Loader{
		PoliciesDir: filepath.Join(cfg.ConfigDir, "policies"),
		DirMapPath:  filepath.Join(cfg.StateDir, "dir-policies.json"),
	}
	sessMgr := session.NewManager()
	auditLog := audit.NewLogger(filepath.Join(cfg.StateDir, "audit.jsonl"))
	oauthRefresher := oauth.NewRefresher(store, cfg.HTTPClient)
	mcpMgr := mcpbridge.NewManager(store)
	ghBroker := github.NewBroker(store, cfg.HTTPClient)
	awsBroker := awssts.NewBroker(store, cfg.HTTPClient)

	var tsGate *tailscale.Gate
	if len(cfg.TailscaleAllow) > 0 || !isLoopbackAddr(cfg.DataAddr) {
		tsGate = tailscale.NewGate(tailscale.NewWhoIsClient(cfg.TailscaleSocket), cfg.TailscaleAllow)
	}

	d := &Daemon{
		cfg:       cfg,
		vault:     store,
		policies:  polLoader,
		sessions:  sessMgr,
		audit:     auditLog,
		oauth:     oauthRefresher,
		mcpBridge: mcpMgr,
		ghBroker:  ghBroker,
		awsBroker: awsBroker,
		adminLn:   adminLn,
		dataLn:    dataLn,
		dataURL:   "http://" + dataLn.Addr().String(),
		done:      make(chan struct{}),
	}

	d.adminSrv = &http.Server{
		Handler:           d.adminHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	d.proxy = proxy.NewHandler(sessMgr, store, auditLog, proxy.Options{
		OAuth:     oauthRefresher,
		MCPBridge: mcpMgr,
		GitHub:    ghBroker,
		AWS:       awsBroker,
		Tailscale: tsGate,
	})
	d.dataSrv = &http.Server{
		Handler:           d.proxy,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		_ = d.adminSrv.Serve(adminLn)
	}()
	go func() {
		_ = d.dataSrv.Serve(dataLn)
	}()

	return d, nil
}

func (d *Daemon) DataURL() string {
	return d.dataURL
}

func (d *Daemon) AdminSocket() string {
	return d.cfg.AdminSocket
}

func (d *Daemon) Done() <-chan struct{} {
	return d.done
}

func (d *Daemon) Shutdown(ctx context.Context) error {
	var shutdownErr error
	d.shutdownOnce.Do(func() {
		// Revoke first: session cleanups close hijacked egress tunnels and
		// cancel in-flight egress forwards, which dataSrv.Shutdown would
		// otherwise wait on (or never see, for hijacked connections).
		d.sessions.RevokeAll()
		errs := []error{shutdownServer(ctx, d.dataSrv), shutdownServer(ctx, d.adminSrv)}
		// Sessions created over admin.sock while the servers drained.
		d.sessions.RevokeAll()
		// Revoked egress requests write their final audit record on return.
		// They get their own grace: ctx may already be spent by the drain.
		waitCtx, cancelWait := context.WithTimeout(context.WithoutCancel(ctx), egressRecordGrace)
		if err := d.proxy.WaitEgress(waitCtx); err != nil {
			errs = append(errs, err)
		}
		cancelWait()
		d.mcpBridge.CloseAll()
		d.vault.Close()
		_ = os.Remove(d.cfg.AdminSocket)
		close(d.done)
		shutdownErr = errors.Join(errs...)
	})
	return shutdownErr
}

// shutdownServer drains srv until ctx expires, then force-closes its remaining
// connections so they do not outlive the vault and sessions they depend on.
// Hijacked (WebSocket) connections are not tracked by net/http and end with
// the process.
func shutdownServer(ctx context.Context, srv *http.Server) error {
	err := srv.Shutdown(ctx)
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	_ = srv.Close()
	return err
}

func (d *Daemon) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", d.handleStatus)
	mux.HandleFunc("GET /v1/check", d.handleCheck)
	mux.HandleFunc("POST /v1/shutdown", d.handleShutdown)
	mux.HandleFunc("GET /v1/secrets", d.handleSecretsList)
	mux.HandleFunc("POST /v1/secrets", d.handleSecretSet)
	mux.HandleFunc("POST /v1/secrets/oauth", d.handleOAuthSet)
	mux.HandleFunc("POST /v1/secrets/ssh", d.handleSSHKeySet)
	mux.HandleFunc("POST /v1/secrets/github-app", d.handleGitHubAppSet)
	mux.HandleFunc("POST /v1/secrets/aws-role", d.handleAWSRoleSet)
	mux.HandleFunc("DELETE /v1/secrets/{name}", d.handleSecretDelete)
	mux.HandleFunc("GET /v1/sessions", d.handleSessionsList)
	mux.HandleFunc("POST /v1/sessions", d.handleSessionCreate)
	mux.HandleFunc("DELETE /v1/sessions/{id}", d.handleSessionRevoke)
	mux.HandleFunc("GET /v1/audit", d.handleAuditTail)
	return mux
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	polNames, _ := d.policies.ListNames()
	writeJSON(w, http.StatusOK, Status{
		PID:            os.Getpid(),
		DataURL:        d.dataURL,
		AdminSocket:    d.cfg.AdminSocket,
		HostID:         d.vault.HostID(),
		ActiveSessions: len(d.sessions.List()),
		SecretsCount:   len(d.vault.List()),
		Policies:       polNames,
		TailscaleAllow: d.cfg.TailscaleAllow,
		OAuthClients:   d.vault.OAuthClients(),
	})
}

func (d *Daemon) handleSecretsList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, d.vault.List())
}

type setSecretRequest struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (d *Daemon) handleSecretSet(w http.ResponseWriter, r *http.Request) {
	var req setSecretRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := d.vault.SetStatic(req.Name, vault.NewSecret(req.Value)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "name": req.Name})
}

type setOAuthRequest struct {
	Name      string    `json:"name"`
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

func (d *Daemon) handleOAuthSet(w http.ResponseWriter, r *http.Request) {
	var req setOAuthRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := d.vault.SetOAuth(req.Name, vault.OAuthCredential{
		Provider:  req.Provider,
		ClientID:  req.ClientID,
		TokenURL:  req.TokenURL,
		RevokeURL: req.RevokeURL,
		Resource:  req.Resource,
		Access:    vault.NewSecret(req.Access),
		Refresh:   vault.NewSecret(req.Refresh),
		ExpiresAt: req.ExpiresAt,
		Scopes:    req.Scopes,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "name": req.Name, "kind": string(vault.KindOAuth)})
}

type setSSHKeyRequest struct {
	Name          string `json:"name"`
	PrivateKeyPEM string `json:"private_key_pem"`
}

func (d *Daemon) handleSSHKeySet(w http.ResponseWriter, r *http.Request) {
	var req setSSHKeyRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fp, err := sshagent.ParseAndFingerprint([]byte(req.PrivateKeyPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err = d.vault.SetSSHKey(req.Name, vault.SSHKeyCredential{
		PrivateKeyPEM: vault.NewSecret(req.PrivateKeyPEM),
		Fingerprint:   fp,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "name": req.Name, "fingerprint": fp})
}

type setGitHubAppRequest struct {
	Name           string `json:"name"`
	AppID          string `json:"app_id"`
	InstallationID string `json:"installation_id"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	APIBaseURL     string `json:"api_base_url,omitempty"`
}

func (d *Daemon) handleGitHubAppSet(w http.ResponseWriter, r *http.Request) {
	var req setGitHubAppRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := github.SignAppJWT(req.AppID, []byte(req.PrivateKeyPEM), time.Now().UTC()); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := d.vault.SetGitHubApp(req.Name, vault.GitHubAppCredential{
		AppID:          req.AppID,
		InstallationID: req.InstallationID,
		PrivateKeyPEM:  vault.NewSecret(req.PrivateKeyPEM),
		APIBaseURL:     req.APIBaseURL,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "name": req.Name, "kind": string(vault.KindGitHubApp)})
}

type setAWSRoleRequest struct {
	Name            string `json:"name"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	RoleARN         string `json:"role_arn"`
	Region          string `json:"region"`
	Endpoint        string `json:"endpoint,omitempty"`
}

func (d *Daemon) handleAWSRoleSet(w http.ResponseWriter, r *http.Request) {
	var req setAWSRoleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := d.vault.SetAWSRole(req.Name, vault.AWSRoleCredential{
		AccessKeyID:     vault.NewSecret(req.AccessKeyID),
		SecretAccessKey: vault.NewSecret(req.SecretAccessKey),
		SessionToken:    vault.NewSecret(req.SessionToken),
		RoleARN:         req.RoleARN,
		Region:          req.Region,
		Endpoint:        req.Endpoint,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "name": req.Name, "kind": string(vault.KindAWSRole)})
}

func (d *Daemon) handleSecretDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var warning string
	if cred, err := d.vault.GetOAuth(name); err == nil && cred.Provider == oauth.ProviderOpenAI {
		revokeCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if err := oauth.RevokeToken(revokeCtx, d.cfg.HTTPClient, cred.RevokeURL, cred.ClientID, cred.Refresh); err != nil {
			warning = fmt.Sprintf("deleted locally, but remote OpenAI token revocation failed: %v", err)
		}
	}
	if err := d.vault.Delete(name); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]string{"status": "deleted", "name": name}
	if warning != "" {
		resp["warning"] = warning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (d *Daemon) handleSessionsList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, d.sessions.List())
}

type createSessionRequest struct {
	Policy string `json:"policy"`
	TTL    string `json:"ttl,omitempty"`
	Label  string `json:"label,omitempty"`
}

func (d *Daemon) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Policy == "" {
		req.Policy = "default"
	}
	pol, err := d.policies.Load(req.Policy)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, policy.ErrPolicyNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		parsed, err := time.ParseDuration(req.TTL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid ttl %q: %v", req.TTL, err))
			return
		}
		ttl = parsed
	}
	created, err := d.sessions.Create(pol, ttl, req.Label, d.dataURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	sid := created.Info.ID
	d.sessions.AttachCleanup(sid, "", func() {
		d.ghBroker.DropSession(sid)
		d.awsBroker.DropSession(sid)
	})

	if pol.SSH != nil {
		sa, err := sshagent.StartSessionAgent(d.cfg.StateDir, sid, pol.Name, pol.SSH, d.sessions, d.vault, d.audit)
		if err != nil {
			_ = d.sessions.Revoke(sid)
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		d.sessions.AttachCleanup(sid, sa.SocketPath(), sa.Close)
		created.Info.SSHAuthSock = sa.SocketPath()
		created.Env["SSH_AUTH_SOCK"] = sa.SocketPath()
	}

	if pol.AWS != nil {
		if awsCred, err := d.vault.GetAWSRole(pol.AWS.Secret); err == nil && awsCred.Region != "" {
			if _, exists := created.Env["AWS_REGION"]; !exists {
				created.Env["AWS_REGION"] = awsCred.Region
			}
		}
	}

	writeJSON(w, http.StatusCreated, created)
}

func (d *Daemon) handleSessionRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "all" {
		n := d.sessions.RevokeAll()
		writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
		return
	}
	if err := d.sessions.Revoke(id); err != nil {
		if errors.Is(err, session.ErrSessionNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": 1, "id": id})
}

func (d *Daemon) handleAuditTail(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	events, err := d.audit.Tail(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// remoteShutdownGrace bounds how long POST /v1/shutdown drains connections
// before force-closing them.
const remoteShutdownGrace = 5 * time.Second

// egressRecordGrace bounds how long Shutdown waits for revoked egress
// requests to write their final audit record.
const egressRecordGrace = 250 * time.Millisecond

func (d *Daemon) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "shutting_down"})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteShutdownGrace)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()
}

func (d *Daemon) handleCheck(w http.ResponseWriter, _ *http.Request) {
	names, err := d.policies.ListNames()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	vaultKinds := make(map[string]vault.Kind)
	for _, m := range d.vault.List() {
		vaultKinds[m.Name] = m.Kind
	}

	report := CheckReport{OK: true, PoliciesChecked: len(names)}
	addIssue := func(polName, field, msg string) {
		report.OK = false
		report.Issues = append(report.Issues, CheckIssue{Policy: polName, Field: field, Message: msg})
	}

	for _, name := range names {
		pol, err := d.policies.Load(name)
		if err != nil {
			addIssue(name, "", err.Error())
			continue
		}
		for routeKey, route := range pol.Routes {
			kind, ok := vaultKinds[route.Secret]
			if !ok {
				addIssue(name, "routes."+routeKey, fmt.Sprintf("missing secret %q in vault", route.Secret))
			} else if kind != vault.KindStatic && kind != vault.KindOAuth {
				addIssue(name, "routes."+routeKey, fmt.Sprintf("secret %q has kind %q (want static or oauth)", route.Secret, kind))
			}
		}
		for bridgeName, bridge := range pol.MCPStdio {
			for envKey, secretName := range bridge.EnvSecrets {
				kind, ok := vaultKinds[secretName]
				if !ok {
					addIssue(name, "mcp_stdio."+bridgeName+"."+envKey, fmt.Sprintf("missing secret %q in vault", secretName))
				} else if kind != vault.KindStatic {
					addIssue(name, "mcp_stdio."+bridgeName+"."+envKey, fmt.Sprintf("secret %q has kind %q (want static)", secretName, kind))
				}
			}
		}
		if pol.SSH != nil {
			for _, keyName := range pol.SSH.Keys {
				kind, ok := vaultKinds[keyName]
				if !ok {
					addIssue(name, "ssh.keys", fmt.Sprintf("missing ssh key %q in vault", keyName))
				} else if kind != vault.KindSSHKey {
					addIssue(name, "ssh.keys", fmt.Sprintf("secret %q has kind %q (want ssh_key)", keyName, kind))
				}
			}
		}
		if pol.GitHub != nil {
			kind, ok := vaultKinds[pol.GitHub.Secret]
			if !ok {
				addIssue(name, "github.secret", fmt.Sprintf("missing github app %q in vault", pol.GitHub.Secret))
			} else if kind != vault.KindGitHubApp {
				addIssue(name, "github.secret", fmt.Sprintf("secret %q has kind %q (want github_app)", pol.GitHub.Secret, kind))
			}
		}
		if pol.AWS != nil {
			kind, ok := vaultKinds[pol.AWS.Secret]
			if !ok {
				addIssue(name, "aws.secret", fmt.Sprintf("missing aws role %q in vault", pol.AWS.Secret))
			} else if kind != vault.KindAWSRole {
				addIssue(name, "aws.secret", fmt.Sprintf("secret %q has kind %q (want aws_role)", pol.AWS.Secret, kind))
			}
		}
	}

	writeJSON(w, http.StatusOK, report)
}

func cleanupOrphanSSHSockets(stateDir string) {
	matches, err := filepath.Glob(filepath.Join(stateDir, "ssh-*.sock"))
	if err != nil {
		return
	}
	for _, p := range matches {
		_ = os.Remove(p)
	}
}

func isSocketAlive(socketPath string) bool {
	conn, err := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": strings.TrimSpace(msg)})
}
