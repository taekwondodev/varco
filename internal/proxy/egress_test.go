package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/tailscale"
)

var loopback = netip.MustParseAddr("127.0.0.1")

type egressEnv struct {
	sessions  *session.Manager
	handler   *Handler
	pol       *policy.Policy
	addr      string
	auditPath string
	hosts     map[string][]netip.Addr
}

// newEgressEnv serves a Handler for policyJSON. allowLoopback opens the
// package-internal seam so tests can reach loopback upstreams.
func newEgressEnv(t *testing.T, policyJSON string, allowLoopback bool) *egressEnv {
	t.Helper()
	pol, err := policy.Parse([]byte(policyJSON))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	env := &egressEnv{
		sessions:  session.NewManager(),
		pol:       pol,
		auditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
		hosts:     make(map[string][]netip.Addr),
	}
	h := NewHandler(env.sessions, nil, audit.NewLogger(env.auditPath))
	h.egressLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if addrs, ok := env.hosts[host]; ok {
			return addrs, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if allowLoopback {
		h.egressBlocked = func(a netip.Addr) bool {
			return !a.Unmap().IsLoopback() && isBlockedEgressAddr(a)
		}
	}
	env.handler = h
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	// Like daemon shutdown: close leftover tunnels and wait for their final
	// audit records before the audit TempDir is removed.
	t.Cleanup(func() {
		env.sessions.RevokeAll()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := h.WaitEgress(ctx); err != nil {
			t.Errorf("WaitEgress: %v", err)
		}
	})
	env.addr = srv.Listener.Addr().String()
	return env
}

func (e *egressEnv) newSession(t *testing.T) session.Created {
	t.Helper()
	created, err := e.sessions.Create(e.pol, time.Hour, "egress", "http://"+e.addr)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return created
}

type egressResult struct {
	status int
	reason string
	header http.Header
	conn   net.Conn
	br     *bufio.Reader
}

// send writes raw bytes to the broker in one write and parses the response
// head. For a successful CONNECT, conn and br carry the tunnel.
func (e *egressEnv) send(t *testing.T, raw string) egressResult {
	t.Helper()
	conn, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatalf("dial broker: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(raw)[0]})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	res := egressResult{status: resp.StatusCode, header: resp.Header, conn: conn, br: br}
	if resp.StatusCode >= 400 {
		var body struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		res.reason = body.Error
	}
	return res
}

func connectReq(authority string, headers ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String()
}

func bearer(token string) string { return "Proxy-Authorization: Bearer " + token }

func basic(user, pass string) string {
	return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func wantDeny(t *testing.T, got egressResult, status int, reason string) {
	t.Helper()
	if got.status != status || got.reason != reason {
		t.Fatalf("got %d %q, want %d %q", got.status, got.reason, status, reason)
	}
}

// startEcho listens on loopback, echoes bytes, and counts accepted connections.
func startEcho(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &accepted
}

func listenerPort(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	var port int
	_, _ = fmt.Sscanf(u.Port(), "%d", &port)
	return port
}

func egressPolicy(ports ...int) string {
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = fmt.Sprint(p)
	}
	return fmt.Sprintf(`{"name":"egress","egress":{"allow_hosts":["example.com","*.example.com"],"allow_ports":[%s]}}`, strings.Join(list, ","))
}

func TestEgressTargetChecks(t *testing.T) {
	pol, err := policy.Parse([]byte(`{"name":"m","egress":{"allow_hosts":["github.com","*.example.com"]}}`))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	cases := []struct {
		requestLine string
		target      string
		reason      string
	}{
		{"CONNECT GitHub.com.:443", "github.com:443", ""},
		{"CONNECT a.example.com:443", "a.example.com:443", ""},
		{"CONNECT example.com:443", "example.com:443", "host_not_allowed"},
		{"CONNECT a.b.example.com:443", "a.b.example.com:443", "host_not_allowed"},
		{"CONNECT github.com:8443", "github.com:8443", "port_not_allowed"},
		{"CONNECT 1.2.3.4:443", "1.2.3.4:443", "ip_literal_not_allowed"},
		{"CONNECT [::1]:443", "[::1]:443", "ip_literal_not_allowed"},
		{"CONNECT [::ffff:127.0.0.1]:443", "[::ffff:127.0.0.1]:443", "ip_literal_not_allowed"},
		{"GET http://github.com/x", "github.com:80", "port_not_allowed"},
		{"GET http://github.com:443/x", "github.com:443", ""},
		{"GET http://[::1]:443/", "[::1]:443", "ip_literal_not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.requestLine, func(t *testing.T) {
			r := readRequest(t, tc.requestLine)
			target, err := parseEgressTarget(r)
			if err != nil {
				t.Fatalf("parse target: %v", err)
			}
			if target.String() != tc.target {
				t.Fatalf("target = %q, want %q", target.String(), tc.target)
			}
			if got := checkEgressTarget(pol.Egress, target); got != tc.reason {
				t.Fatalf("reason = %q, want %q", got, tc.reason)
			}
		})
	}

	for _, line := range []string{
		"CONNECT github.com",
		"CONNECT user@github.com:443",
		"CONNECT github.com:0",
		"CONNECT github.com:65536",
		"CONNECT :443",
		"CONNECT -bad.example.com:443",
		"CONNECT " + strings.Repeat("a", 300) + ".example.com:443",
		"GET https://github.com/",
		"GET http://user@github.com/",
	} {
		t.Run("invalid "+line, func(t *testing.T) {
			r := readRequest(t, line)
			if _, err := parseEgressTarget(r); !errors.Is(err, errInvalidProxyRequest) {
				t.Fatalf("parse %q: err = %v, want invalid_proxy_request", line, err)
			}
		})
	}
}

func readRequest(t *testing.T, requestLine string) *http.Request {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(requestLine + " HTTP/1.1\r\nHost: x\r\n\r\n")))
	if err != nil {
		t.Fatalf("read request %q: %v", requestLine, err)
	}
	return r
}

func TestEgressAuthenticationAndPolicyGate(t *testing.T) {
	echoPort, _ := startEcho(t)
	env := newEgressEnv(t, egressPolicy(echoPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)
	authority := fmt.Sprintf("example.com:%d", echoPort)

	got := env.send(t, connectReq(authority))
	wantDeny(t, got, http.StatusProxyAuthRequired, "proxy_auth_required")
	if pa := got.header.Get("Proxy-Authenticate"); pa != `Basic realm="varco"` {
		t.Fatalf("Proxy-Authenticate = %q", pa)
	}
	for _, h := range []string{
		"X-Varco-Token: " + created.Token,
		"Authorization: Bearer " + created.Token,
		"X-Api-Key: " + created.Token,
		"Proxy-Authorization: Basic !!!",
		"Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(created.Token)),
		"Proxy-Authorization: Digest " + created.Token,
		"Proxy-Authorization: Bearer",
	} {
		got := env.send(t, connectReq(authority, h))
		wantDeny(t, got, http.StatusProxyAuthRequired, "proxy_auth_required")
		if got.header.Get("Proxy-Authenticate") == "" {
			t.Fatalf("missing Proxy-Authenticate for %q", h)
		}
	}

	for _, h := range []string{bearer(created.Token), basic("varco", created.Token), basic(created.Token, ""), basic(created.Token, "x")} {
		if got := env.send(t, connectReq(authority, h)); got.status != http.StatusOK {
			t.Fatalf("%q: status = %d %q, want 200", h, got.status, got.reason)
		}
	}

	wantDeny(t, env.send(t, connectReq(authority, bearer("vrc_short"))), http.StatusProxyAuthRequired, "missing_or_invalid_token")
	wantDeny(t, env.send(t, connectReq(authority, bearer("vrc_"+strings.Repeat("A", 43)))), http.StatusProxyAuthRequired, "unknown_session")

	// Revocation removes the session record, so the existing reason is unknown_session.
	if err := env.sessions.Revoke(created.Info.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	wantDeny(t, env.send(t, connectReq(authority, bearer(created.Token))), http.StatusProxyAuthRequired, "unknown_session")

	t.Run("expired", func(t *testing.T) {
		env := newEgressEnv(t, egressPolicy(echoPort), true)
		now := time.Now().UTC()
		env.sessions.SetClock(func() time.Time { return now })
		created := env.newSession(t)
		now = now.Add(2 * time.Hour)
		wantDeny(t, env.send(t, connectReq(authority, bearer(created.Token))), http.StatusProxyAuthRequired, "session_expired")
	})

	t.Run("rate limit", func(t *testing.T) {
		env := newEgressEnv(t, fmt.Sprintf(`{"name":"rl","rate_limit_rpm":2,"egress":{"allow_hosts":["example.com"],"allow_ports":[%d]}}`, echoPort), true)
		env.hosts["example.com"] = []netip.Addr{loopback}
		created := env.newSession(t)
		for i := 0; i < 2; i++ {
			if got := env.send(t, connectReq(authority, bearer(created.Token))); got.status != http.StatusOK {
				t.Fatalf("CONNECT %d: status = %d %q", i+1, got.status, got.reason)
			}
		}
		wantDeny(t, env.send(t, connectReq(authority, bearer(created.Token))), http.StatusTooManyRequests, "rate_limit_exceeded")
	})

	t.Run("policy without egress", func(t *testing.T) {
		env := newEgressEnv(t, `{"name":"routes-only","routes":{"llm/a":{"target":"https://api.openai.com","secret":"k"}}}`, true)
		created := env.newSession(t)
		wantDeny(t, env.send(t, connectReq(authority, bearer(created.Token))), http.StatusForbidden, "egress_not_allowed")
		abs := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n" + bearer(created.Token) + "\r\n\r\n"
		wantDeny(t, env.send(t, abs), http.StatusForbidden, "egress_not_allowed")
	})
}

// pipelinedConn prepends the CONNECT request to the first write (the TLS
// ClientHello) and strips the CONNECT response from the read side.
type pipelinedConn struct {
	net.Conn
	prefix  []byte
	br      *bufio.Reader
	resp    *http.Response
	respErr error
}

func (c *pipelinedConn) Write(p []byte) (int, error) {
	if c.prefix != nil {
		buf := append(c.prefix, p...)
		c.prefix = nil
		if _, err := c.Conn.Write(buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *pipelinedConn) Read(p []byte) (int, error) {
	if c.resp == nil && c.respErr == nil {
		c.resp, c.respErr = http.ReadResponse(c.br, &http.Request{Method: http.MethodConnect})
		if c.respErr == nil && c.resp.StatusCode != http.StatusOK {
			c.respErr = fmt.Errorf("CONNECT status %d", c.resp.StatusCode)
		}
	}
	if c.respErr != nil {
		return 0, c.respErr
	}
	return c.br.Read(p)
}

func TestEgressConnectTunnelsTLSWithPipelinedClientHello(t *testing.T) {
	var mu sync.Mutex
	var originProxyAuth, originVarco []string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		originProxyAuth = append(originProxyAuth, r.Header.Get("Proxy-Authorization"))
		originVarco = append(originVarco, r.Header.Get("X-Varco-Token"))
		mu.Unlock()
		_, _ = io.WriteString(w, "tls-ok")
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	env := newEgressEnv(t, egressPolicy(originPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)

	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())

	raw, err := net.Dial("tcp", env.addr)
	if err != nil {
		t.Fatalf("dial broker: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	authority := fmt.Sprintf("example.com:%d", originPort)
	pc := &pipelinedConn{Conn: raw, prefix: []byte(connectReq(authority, bearer(created.Token))), br: bufio.NewReader(raw)}
	tlsConn := tls.Client(pc, &tls.Config{ServerName: "example.com", RootCAs: pool})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake through tunnel: %v", err)
	}
	if _, err := io.WriteString(tlsConn, "GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write tunneled request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read tunneled response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("tunneled response = %d %q", resp.StatusCode, body)
	}

	// A standard HTTPS_PROXY client (Basic userinfo in the proxy URL) works too.
	proxyURL := &url.URL{Scheme: "http", Host: env.addr, User: url.UserPassword("varco", created.Token)}
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	defer client.CloseIdleConnections()
	resp, err = client.Get("https://" + authority + "/hello")
	if err != nil {
		t.Fatalf("HTTPS via proxy: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("HTTPS via proxy = %d %q", resp.StatusCode, body)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(originProxyAuth) != 2 {
		t.Fatalf("origin saw %d requests, want 2", len(originProxyAuth))
	}
	for i := range originProxyAuth {
		if originProxyAuth[i] != "" || originVarco[i] != "" {
			t.Fatalf("origin saw proxy credentials: %q %q", originProxyAuth[i], originVarco[i])
		}
	}
}

func TestEgressForwardsAbsoluteHTTPWithoutInjection(t *testing.T) {
	type seen struct {
		host, path, query string
		header            http.Header
	}
	var mu sync.Mutex
	var requests []seen
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, seen{r.Host, r.URL.Path, r.URL.RawQuery, r.Header.Clone()})
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://elsewhere.example.com/landing", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "plain-ok")
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	env := newEgressEnv(t, egressPolicy(originPort, 443), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)
	host := fmt.Sprintf("example.com:%d", originPort)

	// Send a mismatched Host header to verify the proxy normalizes Host to the validated target.
	raw := "GET http://" + host + "/redirect?p=repo.git;a=snapshot&q=1 HTTP/1.1\r\n" +
		"Host: evil.example.net\r\n" +
		bearer(created.Token) + "\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"Connection: X-Hop\r\n" +
		"X-Hop: drop-me\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"X-Varco-Token: " + created.Token + "\r\n" +
		"User-Agent: egress-test\r\n\r\n"
	got := env.send(t, raw)
	if got.status != http.StatusFound || got.header.Get("Location") != "http://elsewhere.example.com/landing" {
		t.Fatalf("redirect not returned verbatim: %d %q", got.status, got.header.Get("Location"))
	}

	mu.Lock()
	if len(requests) != 1 {
		t.Fatalf("origin saw %d requests, want 1 (redirect must not be followed)", len(requests))
	}
	req := requests[0]
	mu.Unlock()
	if req.host != host {
		t.Fatalf("origin Host = %q, want %q", req.host, host)
	}
	if req.path != "/redirect" || req.query != "p=repo.git;a=snapshot&q=1" {
		t.Fatalf("origin request = %q?%q", req.path, req.query)
	}
	for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Hop", "Keep-Alive", "X-Varco-Token", "Authorization"} {
		if v := req.header.Get(name); v != "" {
			t.Fatalf("origin received %s: %q", name, v)
		}
	}
	if req.header.Get("User-Agent") != "egress-test" {
		t.Fatalf("User-Agent = %q, want preserved", req.header.Get("User-Agent"))
	}

	httpsAbs := "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n" + bearer(created.Token) + "\r\n\r\n"
	wantDeny(t, env.send(t, httpsAbs), http.StatusBadRequest, "invalid_proxy_request")
	wantDeny(t, env.send(t, connectReq("example.com", bearer(created.Token))), http.StatusBadRequest, "invalid_proxy_request")
	wantDeny(t, env.send(t, "CONNECT user@example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"+bearer(created.Token)+"\r\n\r\n"), http.StatusBadRequest, "invalid_proxy_request")
}

func TestEgressBlockedAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "169.254.169.254", "100.64.0.1",
		"fd00::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::", "::1", "10.1.2.3", "172.16.0.1",
		"172.31.255.255", "192.168.1.1", "fe80::1", "fe80::1%en0",
		// IPv4 embedded in NAT64 / 6to4 is checked as IPv4.
		"64:ff9b::a00:5", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::6440:1", "64:ff9b::e000:1",
		"2002:7f00:1::", "2002:a00:1::1", "2002:c0a8:101::",
		// IPv4-compatible and local-use NAT64 are blocked outright.
		"::7f00:1", "::808:808", "64:ff9b:1::808:808", "64:ff9b:1:a00:0:500::",
	}
	for _, s := range blocked {
		if !isBlockedEgressAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::8c52:7903", "64:ff9b::808:808", "2002:808:808::1"} {
		if isBlockedEgressAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}

	control := egressControl(isBlockedEgressAddr)
	for _, addr := range []string{"127.0.0.1:443", "[::ffff:127.0.0.1]:443", "[fe80::1%en0]:443", "[64:ff9b::a00:5]:443", "garbage"} {
		if err := control("tcp", addr, nil); !errors.Is(err, errBlockedEgressAddr) {
			t.Errorf("control(%q) = %v, want blocked", addr, err)
		}
	}
	if err := control("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("control(8.8.8.8:443) = %v, want nil", err)
	}

	// Allowlisted name resolving only to loopback, with the production blocklist.
	port, accepted := startEcho(t)
	env := newEgressEnv(t, egressPolicy(port), false)
	env.hosts["example.com"] = []netip.Addr{loopback, netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("::1")}
	created := env.newSession(t)
	host := fmt.Sprintf("example.com:%d", port)
	wantDeny(t, env.send(t, connectReq(host, bearer(created.Token))), http.StatusForbidden, "blocked_address")
	abs := "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n" + bearer(created.Token) + "\r\n\r\n"
	wantDeny(t, env.send(t, abs), http.StatusForbidden, "blocked_address")
	// DNS64 synthesizes 64:ff9b::<v4> next to a private A record.
	env.hosts["dns64.example.com"] = []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("64:ff9b::a00:5")}
	wantDeny(t, env.send(t, connectReq(fmt.Sprintf("dns64.example.com:%d", port), bearer(created.Token))), http.StatusForbidden, "blocked_address")
	if n := accepted.Load(); n != 0 {
		t.Fatalf("blocked upstream accepted %d connections", n)
	}
}

func TestEgressUpstreamFailuresAndProxyEnvIgnored(t *testing.T) {
	recorder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen recorder: %v", err)
	}
	defer recorder.Close()
	var recorded atomic.Int32
	go func() {
		for {
			c, err := recorder.Accept()
			if err != nil {
				return
			}
			recorded.Add(1)
			_ = c.Close()
		}
	}()
	proxyEnv := "http://" + recorder.Addr().String()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, proxyEnv)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	echoPort, echoAccepted := startEcho(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	env := newEgressEnv(t, egressPolicy(echoPort, originPort, closedPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	env.hosts["down.example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)

	wantDeny(t, env.send(t, connectReq("nxdomain.example.com:"+fmt.Sprint(echoPort), bearer(created.Token))), http.StatusBadGateway, "dns_resolution_failed")
	wantDeny(t, env.send(t, connectReq(fmt.Sprintf("down.example.com:%d", closedPort), bearer(created.Token))), http.StatusBadGateway, "upstream_dial_failed")

	got := env.send(t, connectReq(fmt.Sprintf("example.com:%d", echoPort), bearer(created.Token)))
	if got.status != http.StatusOK {
		t.Fatalf("CONNECT status = %d %q", got.status, got.reason)
	}
	_ = got.conn.Close()
	host := fmt.Sprintf("example.com:%d", originPort)
	got = env.send(t, "GET http://"+host+"/ HTTP/1.1\r\nHost: "+host+"\r\n"+bearer(created.Token)+"\r\n\r\n")
	if got.status != http.StatusOK {
		t.Fatalf("forward status = %d %q", got.status, got.reason)
	}
	if n := recorded.Load(); n != 0 {
		t.Fatalf("egress dialed the environment proxy %d times", n)
	}
	if echoAccepted.Load() != 1 {
		t.Fatalf("echo upstream accepted %d connections, want 1", echoAccepted.Load())
	}
}

func expectClosedWithin(t *testing.T, br *bufio.Reader, conn net.Conn, limit time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	buf := make([]byte, 64)
	for {
		if _, err := br.Read(buf); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("connection still open after %s", time.Since(start))
			}
			break
		}
	}
	if elapsed := time.Since(start); elapsed > limit {
		t.Fatalf("connection closed after %s, want within %s", elapsed, limit)
	}
}

func TestEgressSessionEndClosesTunnelsAndForwards(t *testing.T) {
	echoPort, _ := startEcho(t)
	release := make(chan struct{})
	defer close(release)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	env := newEgressEnv(t, egressPolicy(echoPort, originPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	authority := fmt.Sprintf("example.com:%d", echoPort)

	openTunnel := func(t *testing.T, token string) egressResult {
		t.Helper()
		got := env.send(t, connectReq(authority, bearer(token)))
		if got.status != http.StatusOK {
			t.Fatalf("CONNECT status = %d %q", got.status, got.reason)
		}
		if _, err := io.WriteString(got.conn, "ping"); err != nil {
			t.Fatalf("write through tunnel: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(got.br, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("echo through tunnel: %q %v", buf, err)
		}
		return got
	}

	// The tunnel's single allow record still carries the bytes relayed before it was closed.
	wantTunnelBytes := func(t *testing.T, sessionID string) {
		t.Helper()
		ev := waitSessionAllow(t, env.auditPath, sessionID)
		if ev.Method != http.MethodConnect || ev.BytesUp != 4 || ev.BytesDown != 4 {
			t.Fatalf("tunnel record = %+v, want CONNECT with 4 bytes each way", ev)
		}
	}

	t.Run("revoke", func(t *testing.T) {
		created := env.newSession(t)
		tunnel := openTunnel(t, created.Token)
		_ = env.sessions.Revoke(created.Info.ID)
		expectClosedWithin(t, tunnel.br, tunnel.conn, time.Second)
		wantTunnelBytes(t, created.Info.ID)
	})

	t.Run("revoke all", func(t *testing.T) {
		created := env.newSession(t)
		tunnel := openTunnel(t, created.Token)
		env.sessions.RevokeAll()
		// Daemon shutdown relies on the record being on disk once WaitEgress returns.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := env.handler.WaitEgress(ctx); err != nil {
			t.Fatalf("WaitEgress: %v", err)
		}
		if recs := sessionAllowRecords(env.auditPath, created.Info.ID); len(recs) != 1 || recs[0].BytesUp != 4 || recs[0].BytesDown != 4 {
			t.Fatalf("records after WaitEgress = %+v, want one with 4 bytes each way", recs)
		}
		expectClosedWithin(t, tunnel.br, tunnel.conn, time.Second)
	})

	t.Run("expiry", func(t *testing.T) {
		created, err := env.sessions.Create(env.pol, 100*time.Millisecond, "short", "http://"+env.addr)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		tunnel := openTunnel(t, created.Token)
		expectClosedWithin(t, tunnel.br, tunnel.conn, time.Second)
		wantTunnelBytes(t, created.Info.ID)
	})

	t.Run("in-flight forward", func(t *testing.T) {
		created := env.newSession(t)
		host := fmt.Sprintf("example.com:%d", originPort)
		got := env.send(t, "GET http://"+host+"/stream HTTP/1.1\r\nHost: "+host+"\r\n"+bearer(created.Token)+"\r\n\r\n")
		if got.status != http.StatusOK {
			t.Fatalf("forward status = %d %q", got.status, got.reason)
		}
		// Raw chunked framing: the size line precedes the payload line.
		for {
			line, err := got.br.ReadString('\n')
			if err != nil {
				t.Fatalf("reading first chunk: %v", err)
			}
			if strings.Contains(line, "first") {
				break
			}
		}
		_ = env.sessions.Revoke(created.Info.ID)
		expectClosedWithin(t, got.br, got.conn, time.Second)
		// The aborted body copy still records the decoded bytes already relayed.
		ev := waitSessionAllow(t, env.auditPath, created.Info.ID)
		if ev.Method != http.MethodGet || ev.Status != http.StatusOK || ev.BytesUp != 0 || ev.BytesDown != int64(len("first\n")) {
			t.Fatalf("forward record = %+v, want GET 200 with 6 bytes down", ev)
		}
	})
}

func TestEgressFailedForwardKeepsUploadedBytes(t *testing.T) {
	// The origin reads part of the upload, then drops the connection unanswered.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.ReadFull(c, make([]byte, 4096))
		_ = c.Close()
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	env := newEgressEnv(t, egressPolicy(port), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)
	host := fmt.Sprintf("example.com:%d", port)
	body := strings.Repeat("x", 64<<10)
	got := env.send(t, "POST http://"+host+"/upload HTTP/1.1\r\nHost: "+host+"\r\n"+bearer(created.Token)+"\r\nContent-Length: "+fmt.Sprint(len(body))+"\r\n\r\n"+body)
	wantDeny(t, got, http.StatusBadGateway, "upstream_request_failed")

	waitAuditLines(t, env.auditPath, 1)
	data, _ := os.ReadFile(env.auditPath)
	var ev audit.Event
	if err := json.Unmarshal(data, &ev); err != nil || strings.Count(string(data), "\n") != 1 {
		t.Fatalf("audit = %s (%v), want one record", data, err)
	}
	if ev.Decision != audit.DecisionDeny || ev.Reason != "upstream_request_failed" || ev.BytesUp == 0 || ev.BytesUp > int64(len(body)) {
		t.Fatalf("record = %+v, want deny upstream_request_failed with 0 < bytes_up <= %d", ev, len(body))
	}
}

// waitSessionAllow waits for sessionID's allow record and requires it to be the only one.
func waitSessionAllow(t *testing.T, path, sessionID string) audit.Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := sessionAllowRecords(path, sessionID)
		switch {
		case len(found) > 1:
			t.Fatalf("session %s has %d allow records, want 1: %+v", sessionID, len(found), found)
		case len(found) == 1:
			return found[0]
		case time.Now().After(deadline):
			t.Fatalf("no allow record for session %s", sessionID)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func sessionAllowRecords(path, sessionID string) []audit.Event {
	data, _ := os.ReadFile(path)
	var found []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev audit.Event
		if json.Unmarshal([]byte(line), &ev) == nil && ev.SessionID == sessionID && ev.Decision == audit.DecisionAllow {
			found = append(found, ev)
		}
	}
	return found
}

func TestEgressAuditRecords(t *testing.T) {
	echoPort, _ := startEcho(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	env := newEgressEnv(t, egressPolicy(echoPort, originPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)
	tunnelTarget := fmt.Sprintf("example.com:%d", echoPort)
	forwardTarget := fmt.Sprintf("example.com:%d", originPort)

	env.send(t, connectReq(tunnelTarget))
	env.send(t, connectReq("other.test:443", bearer(created.Token)))
	// "hello" is pipelined after the CONNECT headers; " world" follows the 200.
	sent := time.Now()
	tunnel := env.send(t, connectReq("Example.COM.:"+fmt.Sprint(echoPort), bearer(created.Token))+"hello")
	if tunnel.status != http.StatusOK {
		t.Fatalf("CONNECT status = %d %q", tunnel.status, tunnel.reason)
	}
	if _, err := io.WriteString(tunnel.conn, " world"); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	echoed := make([]byte, len("hello world"))
	if _, err := io.ReadFull(tunnel.br, echoed); err != nil || string(echoed) != "hello world" {
		t.Fatalf("echo through tunnel: %q %v", echoed, err)
	}
	// Setup latency is captured before the echo returns, so it cannot exceed this.
	setup := time.Since(sent)
	// The open tunnel has no record yet; relay time must not count as setup latency.
	const relayPause = 50 * time.Millisecond
	time.Sleep(relayPause)
	if data, _ := os.ReadFile(env.auditPath); strings.Count(string(data), "\n") != 2 {
		t.Fatalf("audit before tunnel close:\n%s", data)
	}
	_ = tunnel.conn.Close()
	waitAuditLines(t, env.auditPath, 3)
	env.send(t, "POST http://"+forwardTarget+"/secret-path?secret-query=1 HTTP/1.1\r\nHost: "+forwardTarget+"\r\n"+bearer(created.Token)+"\r\nContent-Length: 11\r\n\r\nsecret-body")
	waitAuditLines(t, env.auditPath, 4)

	data, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	for _, forbidden := range []string{created.Token, "secret-path", "secret-query", "secret-body", "Proxy-Authorization"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("audit log contains %q", forbidden)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	want := []audit.Event{
		{Adapter: "egress", Method: "CONNECT", Target: tunnelTarget, Decision: audit.DecisionDeny, Reason: "proxy_auth_required", Status: 407},
		{Adapter: "egress", Method: "CONNECT", Target: "other.test:443", Decision: audit.DecisionDeny, Reason: "host_not_allowed", Status: 403, SessionID: created.Info.ID, Policy: "egress"},
		{Adapter: "egress", Method: "CONNECT", Target: tunnelTarget, Decision: audit.DecisionAllow, Status: 200, SessionID: created.Info.ID, Policy: "egress", BytesUp: 11, BytesDown: 11},
		{Adapter: "egress", Method: "POST", Target: forwardTarget, Decision: audit.DecisionAllow, Status: 200, SessionID: created.Info.ID, Policy: "egress", BytesUp: 11, BytesDown: 2},
	}
	if len(lines) != len(want) {
		t.Fatalf("audit has %d lines, want %d:\n%s", len(lines), len(want), data)
	}
	for i, line := range lines {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d not JSON: %v", i, err)
		}
		if ev.Timestamp.IsZero() {
			t.Fatalf("line %d missing ts", i)
		}
		if i == 2 && ev.LatencyMS > setup.Milliseconds() {
			t.Fatalf("tunnel latency_ms = %d, want setup latency <= %d (relay paused %s)", ev.LatencyMS, setup.Milliseconds(), relayPause)
		}
		ev.Timestamp, ev.LatencyMS = time.Time{}, 0
		if ev != want[i] {
			t.Fatalf("line %d = %+v, want %+v", i, ev, want[i])
		}
	}
}

func TestEgressForwardUpgradeCountsBothDirections(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "echo" {
			http.Error(w, "upgrade required", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = brw.Flush()
		// Reply only after the client's half-close arrives.
		got, _ := io.ReadAll(brw)
		_, _ = conn.Write(append(got, " done"...))
	}))
	defer origin.Close()
	originPort := listenerPort(t, origin.URL)

	env := newEgressEnv(t, egressPolicy(originPort), true)
	env.hosts["example.com"] = []netip.Addr{loopback}
	created := env.newSession(t)
	host := fmt.Sprintf("example.com:%d", originPort)

	got := env.send(t, "GET http://"+host+"/ws HTTP/1.1\r\nHost: "+host+"\r\nConnection: Upgrade\r\nUpgrade: echo\r\n"+bearer(created.Token)+"\r\n\r\n")
	if got.status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d %q", got.status, got.reason)
	}
	if _, err := io.WriteString(got.conn, "upgraded"); err != nil {
		t.Fatalf("write upgraded stream: %v", err)
	}
	if err := got.conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("half-close: %v", err)
	}
	reply, err := io.ReadAll(got.br)
	if err != nil || string(reply) != "upgraded done" {
		t.Fatalf("reply after half-close: %q %v", reply, err)
	}
	_ = got.conn.Close()

	ev := waitSessionAllow(t, env.auditPath, created.Info.ID)
	if ev.Status != http.StatusSwitchingProtocols || ev.BytesUp != 8 || ev.BytesDown != int64(len("upgraded done")) {
		t.Fatalf("upgrade record = %+v, want 101 with 8 bytes up and 13 down", ev)
	}
}

func waitAuditLines(t *testing.T, path string, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path)
		if strings.Count(string(data), "\n") >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("audit log never reached %d lines", n)
}

func TestEgressDialControlRechecksDialedAddress(t *testing.T) {
	port, accepted := startEcho(t)
	env := newEgressEnv(t, egressPolicy(port), false)
	env.hosts["example.com"] = []netip.Addr{loopback}
	// The pre-dial check passes; only net.Dialer.Control can stop the dial.
	var calls atomic.Int32
	env.handler.egressBlocked = func(netip.Addr) bool { return calls.Add(1) > 1 }
	created := env.newSession(t)
	wantDeny(t, env.send(t, connectReq(fmt.Sprintf("example.com:%d", port), bearer(created.Token))), http.StatusForbidden, "blocked_address")
	if n := accepted.Load(); n != 0 {
		t.Fatalf("Control did not stop the dial: %d connections accepted", n)
	}
}

func TestEgressTailscaleGateRunsBeforeAuthentication(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	h := NewHandler(session.NewManager(), nil, audit.NewLogger(auditPath), Options{Tailscale: tailscale.NewGate(nil, nil)})
	r := httptest.NewRequest(http.MethodConnect, "GitHub.com:443", nil)
	r.RemoteAddr = "100.64.0.5:41000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tailscale_peer_denied") {
		t.Fatalf("got %d %s, want 403 tailscale_peer_denied", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(auditPath)
	var ev audit.Event
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if ev.Adapter != "egress" || ev.Target != "github.com:443" || ev.Reason != "tailscale_peer_denied" {
		t.Fatalf("audit event = %+v", ev)
	}
}
