package mcpbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

type Manager struct {
	vault *vault.Store

	mu      sync.Mutex
	workers map[string]*worker
	closed  bool
}

func NewManager(store *vault.Store) *Manager {
	return &Manager{
		vault:   store,
		workers: make(map[string]*worker),
	}
}

func (m *Manager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	list := make([]*worker, 0, len(m.workers))
	for k, w := range m.workers {
		list = append(list, w)
		delete(m.workers, k)
	}
	m.mu.Unlock()

	for _, w := range list {
		w.close()
	}
}

func (m *Manager) HandleHTTP(w http.ResponseWriter, r *http.Request, policyName, bridgeName string, cfg *policy.MCPStdio) int {
	key := policyName + "/" + bridgeName

	if r.Method == http.MethodDelete {
		m.mu.Lock()
		if existing, ok := m.workers[key]; ok {
			delete(m.workers, key)
			m.mu.Unlock()
			existing.close()
		} else {
			m.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	}

	if r.Method != http.MethodPost {
		writeBridgeErr(w, http.StatusMethodNotAllowed, "mcp stdio bridge requires POST or DELETE")
		return http.StatusMethodNotAllowed
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeBridgeErr(w, http.StatusBadRequest, "failed to read request body")
		return http.StatusBadRequest
	}

	var rpc map[string]json.RawMessage
	if err := json.Unmarshal(body, &rpc); err != nil {
		writeBridgeErr(w, http.StatusBadRequest, "invalid json-rpc payload")
		return http.StatusBadRequest
	}
	if _, hasMethod := rpc["method"]; !hasMethod {
		writeBridgeErr(w, http.StatusBadRequest, "json-rpc payload missing method")
		return http.StatusBadRequest
	}

	wk, err := m.getOrStart(key, cfg)
	if err != nil {
		writeBridgeErr(w, http.StatusServiceUnavailable, err.Error())
		return http.StatusServiceUnavailable
	}

	origID, hasID := rpc["id"]
	isNotification := !hasID || string(origID) == "null"

	if isNotification {
		if err := wk.sendNotification(body); err != nil {
			m.evict(key, wk)
			writeBridgeErr(w, http.StatusBadGateway, err.Error())
			return http.StatusBadGateway
		}
		w.WriteHeader(http.StatusAccepted)
		return http.StatusAccepted
	}

	respBytes, err := wk.roundTrip(r.Context(), rpc, origID)
	if err != nil {
		if errors.Is(err, errWorkerBroken) {
			m.evict(key, wk)
		}
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			status = http.StatusGatewayTimeout
		}
		writeBridgeErr(w, status, err.Error())
		return status
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
	return http.StatusOK
}

func (m *Manager) getOrStart(key string, cfg *policy.MCPStdio) (*worker, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("mcp bridge manager is closed")
	}
	if existing, ok := m.workers[key]; ok && !existing.isClosed() {
		m.mu.Unlock()
		return existing, nil
	}
	m.mu.Unlock()

	env, err := m.buildEnv(cfg)
	if err != nil {
		return nil, err
	}

	wk, err := startWorker(cfg, env, func(dead *worker) {
		m.evict(key, dead)
	})
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		wk.close()
		return nil, errors.New("mcp bridge manager is closed")
	}
	if existing, ok := m.workers[key]; ok && !existing.isClosed() {
		m.mu.Unlock()
		wk.close()
		return existing, nil
	}
	m.workers[key] = wk
	m.mu.Unlock()
	return wk, nil
}

func (m *Manager) evict(key string, wk *worker) {
	m.mu.Lock()
	if m.workers[key] == wk {
		delete(m.workers, key)
	}
	m.mu.Unlock()
	wk.close()
}

func (m *Manager) buildEnv(cfg *policy.MCPStdio) ([]string, error) {
	overrides := make(map[string]string, len(cfg.EnvLiterals)+len(cfg.EnvSecrets))
	for k, v := range cfg.EnvLiterals {
		overrides[k] = v
	}
	for envKey, secretName := range cfg.EnvSecrets {
		sec, _, err := m.vault.Get(secretName)
		if err != nil {
			return nil, fmt.Errorf("mcp_stdio secret %q for %s: %w", secretName, envKey, err)
		}
		overrides[envKey] = sec.Expose()
	}

	base := os.Environ()
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out, nil
}

var errWorkerBroken = errors.New("mcp stdio worker exited")

type worker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *tailBuffer

	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[int64]chan []byte
	closed  bool
	nextID  atomic.Int64

	idleTimer   *time.Timer
	idleTimeout time.Duration
	onIdle      func(*worker)
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newTailBuffer(max int) *tailBuffer {
	return &tailBuffer{max: max}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

func startWorker(cfg *policy.MCPStdio, env []string, onIdle func(*worker)) (*worker, error) {
	cmd := exec.Command(cfg.Command, cfg.Args...)
	cmd.Env = env
	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio stdout pipe: %w", err)
	}
	stderrBuf := newTailBuffer(4096)
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start mcp stdio command %q: %w", cfg.Command, err)
	}

	idleTimeout := cfg.ParsedIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 10 * time.Minute
	}

	w := &worker{
		cmd:         cmd,
		stdin:       stdin,
		stdout:      stdout,
		stderr:      stderrBuf,
		pending:     make(map[int64]chan []byte),
		idleTimeout: idleTimeout,
		onIdle:      onIdle,
	}
	w.idleTimer = time.AfterFunc(idleTimeout, func() {
		if w.onIdle != nil {
			w.onIdle(w)
		}
	})

	go w.readLoop()
	return w, nil
}

func (w *worker) touch() {
	w.mu.Lock()
	if !w.closed && w.idleTimer != nil {
		w.idleTimer.Reset(w.idleTimeout)
	}
	w.mu.Unlock()
}

func (w *worker) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

func (w *worker) readLoop() {
	sc := bufio.NewScanner(w.stdout)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := bytesClone(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var env struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.Unmarshal(line, &env); err != nil || len(env.ID) == 0 {
			continue
		}
		var id int64
		if err := json.Unmarshal(env.ID, &id); err != nil {
			continue
		}
		w.mu.Lock()
		ch, ok := w.pending[id]
		if ok {
			delete(w.pending, id)
		}
		w.mu.Unlock()
		if ok {
			ch <- line
		}
	}
	w.close()
}

func (w *worker) brokenErr(cause error) error {
	tail := ""
	if w.stderr != nil {
		tail = w.stderr.String()
	}
	if tail != "" && cause != nil {
		return fmt.Errorf("%w: %v (stderr: %s)", errWorkerBroken, cause, tail)
	}
	if tail != "" {
		return fmt.Errorf("%w (stderr: %s)", errWorkerBroken, tail)
	}
	if cause != nil {
		return fmt.Errorf("%w: %v", errWorkerBroken, cause)
	}
	return errWorkerBroken
}

func (w *worker) sendNotification(raw []byte) error {
	w.touch()
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.isClosed() {
		return w.brokenErr(nil)
	}
	compact := append(bytesCompact(raw), '\n')
	if _, err := w.stdin.Write(compact); err != nil {
		return w.brokenErr(err)
	}
	return nil
}

func (w *worker) roundTrip(ctx context.Context, rpc map[string]json.RawMessage, origID json.RawMessage) ([]byte, error) {
	w.touch()
	internalID := w.nextID.Add(1)
	ch := make(chan []byte, 1)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil, w.brokenErr(nil)
	}
	w.pending[internalID] = ch
	w.mu.Unlock()

	cleanupPending := func() {
		w.mu.Lock()
		delete(w.pending, internalID)
		w.mu.Unlock()
	}

	outMap := make(map[string]json.RawMessage, len(rpc))
	for k, v := range rpc {
		outMap[k] = v
	}
	outMap["id"] = json.RawMessage(fmt.Sprintf("%d", internalID))
	encoded, err := json.Marshal(outMap)
	if err != nil {
		cleanupPending()
		return nil, err
	}
	encoded = append(encoded, '\n')

	w.writeMu.Lock()
	_, writeErr := w.stdin.Write(encoded)
	w.writeMu.Unlock()
	if writeErr != nil {
		cleanupPending()
		return nil, w.brokenErr(writeErr)
	}

	select {
	case respLine, ok := <-ch:
		if !ok {
			return nil, w.brokenErr(nil)
		}
		var respMap map[string]json.RawMessage
		if err := json.Unmarshal(respLine, &respMap); err != nil {
			return nil, fmt.Errorf("invalid json-rpc response from bridge: %w", err)
		}
		respMap["id"] = origID
		return json.Marshal(respMap)
	case <-ctx.Done():
		cleanupPending()
		return nil, ctx.Err()
	}
}

func (w *worker) close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	if w.idleTimer != nil {
		w.idleTimer.Stop()
	}
	for id, ch := range w.pending {
		close(ch)
		delete(w.pending, id)
	}
	w.mu.Unlock()

	_ = w.stdin.Close()
	if w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
	}
	_ = w.cmd.Wait()
}

func bytesClone(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func bytesCompact(raw []byte) []byte {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}

func writeBridgeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
