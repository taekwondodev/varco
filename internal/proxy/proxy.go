package proxy

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

type Handler struct {
	sessions  *session.Manager
	vault     *vault.Store
	audit     *audit.Logger
	transport http.RoundTripper
}

func NewHandler(sessions *session.Manager, store *vault.Store, logger *audit.Logger) *Handler {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// Preserve upstream/client encodings (e.g. zstd/gzip) untouched for true pass-through.
		DisableCompression: true,
	}
	return &Handler{
		sessions:  sessions,
		vault:     store,
		audit:     logger,
		transport: tr,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	adapter, routeName, remainder, rawRemainder, err := parseRoutePath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		h.deny(w, audit.Event{
			Method: r.Method,
			Target: r.URL.Path,
			Reason: err.Error(),
		}, http.StatusBadRequest, start)
		return
	}

	token := extractSessionToken(r)
	sess, denyReason, ok := h.sessions.Authenticate(token)
	if !ok {
		status := http.StatusUnauthorized
		ev := audit.Event{
			Adapter: adapter,
			Route:   routeName,
			Method:  r.Method,
			Target:  remainder,
			Reason:  denyReason,
		}
		if sess != nil {
			ev.SessionID = sess.ID
			ev.Policy = sess.Policy.Name
		}
		if denyReason == "rate_limit_exceeded" {
			status = http.StatusTooManyRequests
		}
		h.deny(w, ev, status, start)
		return
	}

	routeKey := adapter + "/" + routeName
	route, exists := sess.Policy.Routes[routeKey]
	if !exists {
		h.deny(w, audit.Event{
			SessionID: sess.ID,
			Policy:    sess.Policy.Name,
			Adapter:   adapter,
			Route:     routeName,
			Method:    r.Method,
			Target:    remainder,
			Reason:    "route_not_allowed",
		}, http.StatusForbidden, start)
		return
	}

	if !route.AllowsMethod(r.Method) {
		h.deny(w, audit.Event{
			SessionID: sess.ID,
			Policy:    sess.Policy.Name,
			Adapter:   adapter,
			Route:     routeName,
			Method:    r.Method,
			Target:    route.TargetURL.Host + remainder,
			Reason:    "method_not_allowed",
		}, http.StatusMethodNotAllowed, start)
		return
	}

	if hasPathTraversal(r.URL.Path, r.URL.RawPath, rawRemainder) {
		h.deny(w, audit.Event{
			SessionID: sess.ID,
			Policy:    sess.Policy.Name,
			Adapter:   adapter,
			Route:     routeName,
			Method:    r.Method,
			Target:    route.TargetURL.Host + remainder,
			Reason:    "path_traversal_rejected",
		}, http.StatusBadRequest, start)
		return
	}

	if !route.AllowsPath(remainder) {
		h.deny(w, audit.Event{
			SessionID: sess.ID,
			Policy:    sess.Policy.Name,
			Adapter:   adapter,
			Route:     routeName,
			Method:    r.Method,
			Target:    route.TargetURL.Host + remainder,
			Reason:    "path_not_allowed",
		}, http.StatusForbidden, start)
		return
	}

	secret, _, err := h.vault.Get(route.Secret)
	if err != nil {
		reason := "secret_lookup_failed"
		if errors.Is(err, vault.ErrNotFound) {
			reason = "secret_not_found"
		}
		h.deny(w, audit.Event{
			SessionID: sess.ID,
			Policy:    sess.Policy.Name,
			Adapter:   adapter,
			Route:     routeName,
			Method:    r.Method,
			Target:    route.TargetURL.Host + remainder,
			Reason:    reason,
		}, http.StatusServiceUnavailable, start)
		return
	}

	targetPath := joinTargetPath(route.TargetURL.Path, remainder)
	statusRec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	rp := &httputil.ReverseProxy{
		Transport:     h.transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = route.TargetURL.Scheme
			pr.Out.URL.Host = route.TargetURL.Host
			pr.Out.URL.Path = targetPath
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = route.TargetURL.Host

			// Strip broker session token headers before injecting the upstream credential.
			pr.Out.Header.Del("X-Varco-Token")
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")

			injectHeader := route.ResolvedAuthHeader()
			injectValue := route.ResolvedAuthPrefix() + secret.Expose()
			pr.Out.Header.Set(injectHeader, injectValue)
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			writeJSONError(rw, http.StatusBadGateway, "upstream request failed")
		},
	}

	rp.ServeHTTP(statusRec, r)

	_ = h.audit.Record(audit.Event{
		SessionID: sess.ID,
		Policy:    sess.Policy.Name,
		Adapter:   adapter,
		Route:     routeName,
		Method:    r.Method,
		Target:    route.TargetURL.Host + targetPath,
		Decision:  audit.DecisionAllow,
		Status:    statusRec.status,
		LatencyMS: time.Since(start).Milliseconds(),
	})
}

func (h *Handler) deny(w http.ResponseWriter, ev audit.Event, status int, start time.Time) {
	ev.Decision = audit.DecisionDeny
	ev.Status = status
	ev.LatencyMS = time.Since(start).Milliseconds()
	_ = h.audit.Record(ev)
	writeJSONError(w, status, ev.Reason)
}

func parseRoutePath(urlPath, rawPath string) (adapter, routeName, cleanRemainder, rawRemainder string, err error) {
	trimmed := strings.TrimPrefix(urlPath, "/")
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", "", errors.New("invalid_route_path")
	}
	adapter = parts[0]
	if adapter != "llm" && adapter != "mcp" && adapter != "http" {
		return "", "", "", "", errors.New("unknown_adapter")
	}
	routeName = parts[1]
	rem := "/"
	if len(parts) == 3 && parts[2] != "" {
		rem = "/" + parts[2]
	}
	cleanRem := path.Clean(rem)
	if !strings.HasPrefix(cleanRem, "/") {
		cleanRem = "/" + cleanRem
	}
	if strings.HasSuffix(rem, "/") && cleanRem != "/" {
		cleanRem += "/"
	}

	rawRem := rem
	if rawPath != "" {
		rawTrimmed := strings.TrimPrefix(rawPath, "/")
		rawParts := strings.SplitN(rawTrimmed, "/", 3)
		if len(rawParts) == 3 {
			rawRem = "/" + rawParts[2]
		}
	}
	return adapter, routeName, cleanRem, rawRem, nil
}

func hasPathTraversal(urlPath, rawPath, rawRemainder string) bool {
	for _, candidate := range []string{urlPath, rawPath, rawRemainder} {
		if candidate == "" {
			continue
		}
		lower := strings.ToLower(candidate)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(candidate, "\\") {
			return true
		}
		for _, seg := range strings.Split(candidate, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func joinTargetPath(basePath, remainder string) string {
	base := strings.TrimRight(basePath, "/")
	if base == "" {
		return remainder
	}
	if remainder == "/" {
		return base
	}
	return base + remainder
}

func extractSessionToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Varco-Token")); tok != "" {
		return tok
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		if strings.HasPrefix(auth, "Bearer ") {
			return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
		if strings.HasPrefix(auth, "bearer ") {
			return strings.TrimSpace(strings.TrimPrefix(auth, "bearer "))
		}
	}
	if key := strings.TrimSpace(r.Header.Get("X-Api-Key")); key != "" {
		return key
	}
	return ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

var _ = (*policy.Route)(nil)
var _ = (*url.URL)(nil)
