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
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/proxy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

const DefaultDataAddr = "127.0.0.1:7420"

type Config struct {
	StateDir    string
	ConfigDir   string
	DataAddr    string
	AdminSocket string
	KeyProvider keychain.KeyProvider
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
	PID            int      `json:"pid"`
	DataURL        string   `json:"data_url"`
	AdminSocket    string   `json:"admin_socket"`
	HostID         string   `json:"host_id"`
	ActiveSessions int      `json:"active_sessions"`
	SecretsCount   int      `json:"secrets_count"`
	Policies       []string `json:"policies"`
}

type Daemon struct {
	cfg       Config
	vault     *vault.Store
	policies  *policy.Loader
	sessions  *session.Manager
	audit     *audit.Logger
	adminSrv  *http.Server
	dataSrv   *http.Server
	adminLn   net.Listener
	dataLn    net.Listener
	dataURL   string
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

	polLoader := &policy.Loader{
		PoliciesDir: filepath.Join(cfg.ConfigDir, "policies"),
		DirMapPath:  filepath.Join(cfg.StateDir, "dir-policies.json"),
	}
	sessMgr := session.NewManager()
	auditLog := audit.NewLogger(filepath.Join(cfg.StateDir, "audit.jsonl"))

	if len(cfg.AdminSocket) >= 104 {
		store.Close()
		return nil, fmt.Errorf("admin socket path too long for macOS unix socket (%d >= 104 bytes): %s", len(cfg.AdminSocket), cfg.AdminSocket)
	}
	// Reject starting a second daemon against a live admin socket.
	if isSocketAlive(cfg.AdminSocket) {
		store.Close()
		return nil, fmt.Errorf("varco daemon is already running on %s", cfg.AdminSocket)
	}
	_ = os.Remove(cfg.AdminSocket)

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

	d := &Daemon{
		cfg:      cfg,
		vault:    store,
		policies: polLoader,
		sessions: sessMgr,
		audit:    auditLog,
		adminLn:  adminLn,
		dataLn:   dataLn,
		dataURL:  "http://" + dataLn.Addr().String(),
	}

	d.adminSrv = &http.Server{
		Handler:           d.adminHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	d.dataSrv = &http.Server{
		Handler:           proxy.NewHandler(sessMgr, store, auditLog),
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

func (d *Daemon) Shutdown(ctx context.Context) error {
	var errs []error
	if err := d.dataSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errs = append(errs, err)
	}
	if err := d.adminSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errs = append(errs, err)
	}
	d.sessions.RevokeAll()
	d.vault.Close()
	_ = os.Remove(d.cfg.AdminSocket)
	return errors.Join(errs...)
}

func (d *Daemon) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", d.handleStatus)
	mux.HandleFunc("GET /v1/secrets", d.handleSecretsList)
	mux.HandleFunc("POST /v1/secrets", d.handleSecretSet)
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

func (d *Daemon) handleSecretDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := d.vault.Delete(name); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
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

func isSocketAlive(socketPath string) bool {
	conn, err := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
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
