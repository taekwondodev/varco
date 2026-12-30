package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
)

const (
	egressAdapter     = "egress"
	egressDialTimeout = 30 * time.Second
)

var (
	errInvalidProxyRequest = errors.New("invalid_proxy_request")
	errBlockedEgressAddr   = errors.New("egress destination address is blocked")
	errEgressConnUsed      = errors.New("egress upstream connection already used")

	// extraBlockedEgressPrefixes covers ranges not included in netip.Addr's
	// built-in IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast/IsUnspecified checks.
	extraBlockedEgressPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		// IPv4-compatible (deprecated) and local-use NAT64, whose IPv4
		// position is operator-defined: no legitimate egress destination.
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}

	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// isEgressRequest reports whether r is forward-proxy traffic (CONNECT or an
// absolute-form request-URI) instead of an origin-form data-plane route.
func isEgressRequest(r *http.Request) bool {
	return r.Method == http.MethodConnect || r.URL.IsAbs()
}

func isBlockedEgressAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() {
		return true
	}
	if v4, ok := embeddedIPv4(a); ok {
		return isBlockedEgressAddr(v4)
	}
	for _, p := range extraBlockedEgressPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// embeddedIPv4 returns the IPv4 address carried by a NAT64 well-known-prefix
// (RFC 6052) or 6to4 (RFC 3056) address. A DNS64 resolver synthesizes
// 64:ff9b::<v4> for any A record, so the embedded address must pass the same
// blocklist; public embeddings stay reachable on IPv6-only NAT64 networks.
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case nat64WellKnown.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

func defaultEgressLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// egressControl re-checks the socket address actually being dialed, so no
// resolution step between the policy check and connect(2) can reach a blocked range.
func egressControl(blocked func(netip.Addr) bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || blocked(ap.Addr()) {
			return errBlockedEgressAddr
		}
		return nil
	}
}

type egressTarget struct {
	host      string
	port      int
	ipLiteral bool
}

func (t egressTarget) String() string {
	if t.host == "" {
		return ""
	}
	return net.JoinHostPort(t.host, strconv.Itoa(t.port))
}

// parseEgressTarget extracts the normalized destination from a CONNECT
// authority or an absolute-form http:// request-URI.
func parseEgressTarget(r *http.Request) (egressTarget, error) {
	var host, portStr string
	var bracketed bool
	if r.Method == http.MethodConnect {
		authority := r.RequestURI
		if authority == "" || strings.ContainsAny(authority, "/@?#") {
			return egressTarget{}, errInvalidProxyRequest
		}
		h, p, err := net.SplitHostPort(authority)
		if err != nil {
			return egressTarget{}, errInvalidProxyRequest
		}
		host, portStr, bracketed = h, p, strings.HasPrefix(authority, "[")
	} else {
		if r.URL.Scheme != "http" || r.URL.User != nil {
			return egressTarget{}, errInvalidProxyRequest
		}
		host, portStr, bracketed = r.URL.Hostname(), r.URL.Port(), strings.HasPrefix(r.URL.Host, "[")
		if portStr == "" {
			portStr = "80"
		}
	}
	if host == "" {
		return egressTarget{}, errInvalidProxyRequest
	}
	port, ok := parsePort(portStr)
	if !ok {
		return egressTarget{}, errInvalidProxyRequest
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return egressTarget{host: addr.String(), port: port, ipLiteral: true}, nil
	}
	host = policy.NormalizeEgressHost(host)
	if bracketed || !policy.ValidHostname(host) {
		return egressTarget{}, errInvalidProxyRequest
	}
	return egressTarget{host: host, port: port}, nil
}

func parsePort(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// checkEgressTarget returns the deny reason for t under grant, or "" when allowed.
func checkEgressTarget(grant *policy.EgressGrant, t egressTarget) string {
	switch {
	case t.ipLiteral:
		return "ip_literal_not_allowed"
	case !grant.AllowsHost(t.host):
		return "host_not_allowed"
	case !grant.AllowsPort(t.port):
		return "port_not_allowed"
	}
	return ""
}

// proxyAuthToken reads the session token from Proxy-Authorization only:
// "Bearer <token>" or Basic with the token as password (or as username when
// the password is empty).
func proxyAuthToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, cred, ok := strings.Cut(strings.TrimSpace(values[0]), " ")
	if !ok {
		return "", false
	}
	cred = strings.TrimSpace(cred)
	switch strings.ToLower(scheme) {
	case "bearer":
		return cred, cred != ""
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			return "", false
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok {
			return "", false
		}
		if strings.HasPrefix(pass, session.TokenPrefix) {
			return pass, true
		}
		if strings.HasPrefix(user, session.TokenPrefix) {
			return user, true
		}
		if pass != "" {
			return pass, true
		}
		return user, user != ""
	}
	return "", false
}

func (h *Handler) serveEgress(w http.ResponseWriter, r *http.Request, start time.Time) {
	target, targetErr := parseEgressTarget(r)
	ev := audit.Event{Adapter: egressAdapter, Method: r.Method, Target: target.String()}

	token, ok := proxyAuthToken(r)
	if !ok {
		h.denyEgress(w, r, ev, http.StatusProxyAuthRequired, "proxy_auth_required", start)
		return
	}
	sess, reason, ok := h.sessions.Authenticate(token)
	if sess != nil {
		ev.SessionID = sess.ID
		ev.Policy = sess.Policy.Name
	}
	if !ok {
		status := http.StatusProxyAuthRequired
		if reason == "rate_limit_exceeded" {
			status = http.StatusTooManyRequests
		}
		h.denyEgress(w, r, ev, status, reason, start)
		return
	}
	grant := sess.Policy.Egress
	if grant == nil {
		h.denyEgress(w, r, ev, http.StatusForbidden, "egress_not_allowed", start)
		return
	}
	if targetErr != nil {
		h.denyEgress(w, r, ev, http.StatusBadRequest, targetErr.Error(), start)
		return
	}
	if reason := checkEgressTarget(grant, target); reason != "" {
		h.denyEgress(w, r, ev, http.StatusForbidden, reason, start)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conns := &egressConns{cancel: cancel}
	defer h.tunnels.track(h.sessions, sess.ID, conns)()

	upstream, status, reason := h.dialEgress(ctx, target)
	if upstream == nil {
		h.denyEgress(w, r, ev, status, reason, start)
		return
	}
	defer upstream.Close()
	if !conns.add(upstream) {
		h.denyEgress(w, r, ev, http.StatusProxyAuthRequired, "session_revoked", start)
		return
	}

	if r.Method == http.MethodConnect {
		h.serveConnect(w, ev, conns, upstream, start)
		return
	}
	h.serveForward(w, r.WithContext(ctx), ev, upstream, start)
}

func (h *Handler) denyEgress(w http.ResponseWriter, r *http.Request, ev audit.Event, status int, reason string, start time.Time) {
	if status == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="varco"`)
	}
	if r.Method == http.MethodConnect {
		// Bytes pipelined after a refused CONNECT must not be parsed as a new request.
		w.Header().Set("Connection", "close")
	}
	ev.Reason = reason
	h.deny(w, ev, status, start)
}

// dialEgress resolves the target and dials only permitted addresses. It
// returns the connection, or a deny status and reason.
func (h *Handler) dialEgress(ctx context.Context, t egressTarget) (net.Conn, int, string) {
	addrs, err := h.egressLookup(ctx, t.host)
	if err != nil || len(addrs) == 0 {
		return nil, http.StatusBadGateway, "dns_resolution_failed"
	}

	permitted := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if addr = addr.Unmap(); !h.egressBlocked(addr) {
			permitted = append(permitted, addr)
		}
	}
	if len(permitted) == 0 {
		return nil, http.StatusForbidden, "blocked_address"
	}

	dialCtx, cancel := context.WithTimeout(ctx, egressDialTimeout)
	defer cancel()
	deadline, _ := dialCtx.Deadline()
	dialer := &net.Dialer{Control: egressControl(h.egressBlocked)}

	dialFailed := false
	for i, addr := range permitted {
		// Split the remaining budget so one blackholed address cannot starve the rest.
		attemptCtx, attemptCancel := context.WithTimeout(dialCtx, time.Until(deadline)/time.Duration(len(permitted)-i))
		conn, err := dialer.DialContext(attemptCtx, "tcp", netip.AddrPortFrom(addr, uint16(t.port)).String())
		attemptCancel()
		if err == nil {
			return conn, 0, ""
		}
		if !errors.Is(err, errBlockedEgressAddr) {
			dialFailed = true
		}
		if dialCtx.Err() != nil {
			break
		}
	}
	if !dialFailed {
		return nil, http.StatusForbidden, "blocked_address"
	}
	return nil, http.StatusBadGateway, "upstream_dial_failed"
}

func (h *Handler) serveConnect(w http.ResponseWriter, ev audit.Event, conns *egressConns, upstream net.Conn, start time.Time) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		ev.Reason = "hijack_unsupported"
		h.deny(w, ev, http.StatusInternalServerError, start)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		ev.Decision, ev.Reason, ev.LatencyMS = audit.DecisionDeny, "hijack_failed", time.Since(start).Milliseconds()
		_ = h.audit.Record(ev)
		return
	}
	defer client.Close()
	if !conns.add(client) {
		ev.Decision, ev.Reason, ev.LatencyMS = audit.DecisionDeny, "session_revoked", time.Since(start).Milliseconds()
		_ = h.audit.Record(ev)
		return
	}
	_ = client.SetDeadline(time.Time{})

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		ev.Decision, ev.Reason, ev.LatencyMS = audit.DecisionDeny, "client_disconnected", time.Since(start).Milliseconds()
		_ = h.audit.Record(ev)
		return
	}
	ev.Decision, ev.Status, ev.LatencyMS = audit.DecisionAllow, http.StatusOK, time.Since(start).Milliseconds()
	_ = h.audit.Record(ev)

	// Forward bytes the client pipelined after the CONNECT headers (e.g. a TLS ClientHello).
	if err := forwardBuffered(brw.Reader, upstream); err != nil {
		return
	}
	relay(client, upstream)
}

func forwardBuffered(br *bufio.Reader, dst io.Writer) error {
	n := br.Buffered()
	if n == 0 {
		return nil
	}
	pending, err := br.Peek(n)
	if err != nil {
		return err
	}
	_, err = dst.Write(pending)
	return err
}

// relay copies bytes in both directions, propagating half-closes, and
// returns once both directions finish.
func relay(client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = client.Close()
			_ = upstream.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go pipe(upstream, client)
	go pipe(client, upstream)
	wg.Wait()
}

func (h *Handler) serveForward(w http.ResponseWriter, r *http.Request, ev audit.Event, upstream net.Conn, start time.Time) {
	var used atomic.Bool
	tr := &http.Transport{
		// Never consult HTTP_PROXY/HTTPS_PROXY/ALL_PROXY: use the checked connection only.
		Proxy: nil,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errEgressConnUsed
			}
			return upstream, nil
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	defer tr.CloseIdleConnections()

	recorded := false
	record := func(decision audit.Decision, status int, reason string) {
		if recorded {
			return
		}
		recorded = true
		ev.Decision, ev.Status, ev.Reason = decision, status, reason
		ev.LatencyMS = time.Since(start).Milliseconds()
		_ = h.audit.Record(ev)
	}
	defer record(audit.DecisionDeny, http.StatusBadGateway, "upstream_request_failed")

	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Match Host to the validated target authority so a mismatched
			// client Host header cannot front another vhost on the same IP.
			pr.Out.Host = pr.In.URL.Host
			// ReverseProxy already strips hop-by-hop headers; drop proxy and
			// broker credentials explicitly. Nothing is injected.
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Proxy-Connection")
			pr.Out.Header.Del("X-Varco-Token")
			// Keep the query byte-for-byte; Rewrite would otherwise drop ";" segments.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		},
		ModifyResponse: func(resp *http.Response) error {
			record(audit.DecisionAllow, resp.StatusCode, "")
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			record(audit.DecisionDeny, http.StatusBadGateway, "upstream_request_failed")
			writeJSONError(rw, http.StatusBadGateway, "upstream_request_failed")
		},
	}
	rp.ServeHTTP(w, r)
}

// egressConns is one egress request's closable state: its context and the
// connections it owns. close is idempotent and safe from any goroutine.
type egressConns struct {
	mu     sync.Mutex
	closed bool
	conns  []io.Closer
	cancel context.CancelFunc
}

// add registers c, or closes it immediately and returns false when the
// request was already closed by session cleanup.
func (e *egressConns) add(c io.Closer) bool {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = c.Close()
		return false
	}
	e.conns = append(e.conns, c)
	e.mu.Unlock()
	return true
}

func (e *egressConns) close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	conns := e.conns
	e.conns = nil
	e.mu.Unlock()
	e.cancel()
	for _, c := range conns {
		_ = c.Close()
	}
}

// tunnelRegistry tracks open egress requests per session so revocation,
// expiry, and shutdown close them through session cleanup hooks.
type tunnelRegistry struct {
	mu        sync.Mutex
	nextID    uint64
	bySession map[string]map[uint64]*egressConns
}

func newTunnelRegistry() *tunnelRegistry {
	return &tunnelRegistry{bySession: make(map[string]map[uint64]*egressConns)}
}

// track registers conns under sessionID and returns a release func. The
// session cleanup hook is attached once per session; if the session is
// already gone, AttachCleanup runs it immediately and closes conns.
func (t *tunnelRegistry) track(sessions *session.Manager, sessionID string, conns *egressConns) func() {
	t.mu.Lock()
	t.nextID++
	id := t.nextID
	set, attached := t.bySession[sessionID]
	if !attached {
		set = make(map[uint64]*egressConns)
		t.bySession[sessionID] = set
	}
	set[id] = conns
	t.mu.Unlock()

	if !attached {
		sessions.AttachCleanup(sessionID, "", func() { t.closeSession(sessionID) })
	}
	return func() {
		t.mu.Lock()
		if set, ok := t.bySession[sessionID]; ok {
			delete(set, id)
		}
		t.mu.Unlock()
	}
}

func (t *tunnelRegistry) closeSession(sessionID string) {
	t.mu.Lock()
	set := t.bySession[sessionID]
	delete(t.bySession, sessionID)
	t.mu.Unlock()
	for _, conns := range set {
		conns.close()
	}
}
