package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	DefaultTTL = 4 * time.Hour
	MaxTTL     = 24 * time.Hour
)

var (
	ErrPolicyNotFound = errors.New("policy not found")
	validPolicyNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validRouteKeyRE   = regexp.MustCompile(`^(llm|mcp|http)/[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validMethodRE     = regexp.MustCompile(`^[A-Z]+$`)
	validEnvKeyRE     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

type Route struct {
	Target       string   `json:"target"`
	Secret       string   `json:"secret"`
	AuthHeader   string   `json:"auth_header,omitempty"`
	AuthPrefix   *string  `json:"auth_prefix,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`

	Adapter   string   `json:"-"`
	RouteName string   `json:"-"`
	TargetURL *url.URL `json:"-"`
}

func (r *Route) ResolvedAuthHeader() string {
	if r.AuthHeader == "" {
		return "Authorization"
	}
	return r.AuthHeader
}

func (r *Route) ResolvedAuthPrefix() string {
	if r.AuthPrefix == nil {
		if strings.EqualFold(r.ResolvedAuthHeader(), "Authorization") {
			return "Bearer "
		}
		return ""
	}
	return *r.AuthPrefix
}

func (r *Route) AllowsMethod(method string) bool {
	if len(r.Methods) == 0 {
		return true
	}
	return slices.Contains(r.Methods, method)
}

func (r *Route) AllowsPath(cleanPath string) bool {
	if len(r.PathPrefixes) == 0 {
		return true
	}
	for _, prefix := range r.PathPrefixes {
		if prefix == "/" {
			return true
		}
		if cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/") || (strings.HasSuffix(prefix, "/") && strings.HasPrefix(cleanPath, prefix)) {
			return true
		}
	}
	return false
}

type MCPStdio struct {
	Command     string            `json:"command"`
	Args        []string          `json:"args,omitempty"`
	EnvSecrets  map[string]string `json:"env_secrets,omitempty"`
	EnvLiterals map[string]string `json:"env,omitempty"`
	WorkDir     string            `json:"workdir,omitempty"`
	IdleTimeout string            `json:"idle_timeout,omitempty"`

	ParsedIdleTimeout time.Duration `json:"-"`
}

type SSHGrant struct {
	Keys            []string `json:"keys"`
	AllowedHostKeys []string `json:"allowed_host_keys,omitempty"`
	AllowUnbound    bool     `json:"allow_unbound,omitempty"`
}

type GitHubGrant struct {
	Secret       string            `json:"secret"`
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`
}

type AWSGrant struct {
	Secret          string          `json:"secret"`
	SessionPolicy   json.RawMessage `json:"session_policy,omitempty"`
	DurationSeconds int             `json:"duration_seconds,omitempty"`
}

type Policy struct {
	Name         string               `json:"name"`
	DefaultTTL   string               `json:"default_ttl,omitempty"`
	RateLimitRPM int                  `json:"rate_limit_rpm,omitempty"`
	Env          map[string]string    `json:"env,omitempty"`
	Routes       map[string]*Route    `json:"routes,omitempty"`
	MCPStdio     map[string]*MCPStdio `json:"mcp_stdio,omitempty"`
	SSH          *SSHGrant            `json:"ssh,omitempty"`
	GitHub       *GitHubGrant         `json:"github,omitempty"`
	AWS          *AWSGrant            `json:"aws,omitempty"`

	ParsedTTL time.Duration `json:"-"`
}

func Parse(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) Validate() error {
	if !validPolicyNameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid policy name %q", p.Name)
	}
	if p.DefaultTTL == "" {
		p.ParsedTTL = DefaultTTL
	} else {
		d, err := time.ParseDuration(p.DefaultTTL)
		if err != nil || d <= 0 || d > MaxTTL {
			return fmt.Errorf("invalid default_ttl %q (must be > 0 and <= %s)", p.DefaultTTL, MaxTTL)
		}
		p.ParsedTTL = d
	}
	if p.RateLimitRPM < 0 {
		return fmt.Errorf("invalid rate_limit_rpm %d", p.RateLimitRPM)
	}
	for k, v := range p.Env {
		if !validEnvKeyRE.MatchString(k) {
			return fmt.Errorf("invalid env variable name %q", k)
		}
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("empty env binding for %q", k)
		}
	}
	if len(p.Routes) == 0 && len(p.MCPStdio) == 0 && p.SSH == nil && p.GitHub == nil && p.AWS == nil {
		return errors.New("policy must declare at least one route or capability grant")
	}

	for key, route := range p.Routes {
		if !validRouteKeyRE.MatchString(key) {
			return fmt.Errorf("invalid route key %q (expected llm|mcp|http/<name>)", key)
		}
		if route == nil {
			return fmt.Errorf("route %q is null", key)
		}
		parts := strings.SplitN(key, "/", 2)
		route.Adapter = parts[0]
		route.RouteName = parts[1]

		u, err := url.Parse(route.Target)
		if err != nil || u.Host == "" {
			return fmt.Errorf("route %q has invalid target URL %q", key, route.Target)
		}
		if u.User != nil || u.Fragment != "" {
			return fmt.Errorf("route %q target URL must not contain credentials or fragment", key)
		}
		if u.Scheme != "https" {
			if u.Scheme != "http" || !isLoopbackHost(u.Hostname()) {
				return fmt.Errorf("route %q target %q must use https (http allowed only for loopback)", key, route.Target)
			}
		}
		route.TargetURL = u

		if strings.TrimSpace(route.Secret) == "" {
			return fmt.Errorf("route %q must specify a secret name", key)
		}
		for _, m := range route.Methods {
			if !validMethodRE.MatchString(m) {
				return fmt.Errorf("route %q has invalid HTTP method %q", key, m)
			}
		}
		for _, pref := range route.PathPrefixes {
			if !strings.HasPrefix(pref, "/") || strings.Contains(pref, "..") {
				return fmt.Errorf("route %q has invalid path prefix %q", key, pref)
			}
		}
	}

	for name, bridge := range p.MCPStdio {
		if !validPolicyNameRE.MatchString(name) {
			return fmt.Errorf("invalid mcp_stdio name %q", name)
		}
		if bridge == nil || strings.TrimSpace(bridge.Command) == "" {
			return fmt.Errorf("mcp_stdio %q requires a command", name)
		}
		if _, collision := p.Routes["mcp/"+name]; collision {
			return fmt.Errorf("mcp_stdio %q conflicts with remote route mcp/%s", name, name)
		}
		for envKey, secretName := range bridge.EnvSecrets {
			if !validEnvKeyRE.MatchString(envKey) || strings.TrimSpace(secretName) == "" {
				return fmt.Errorf("mcp_stdio %q has invalid env_secrets entry %q", name, envKey)
			}
		}
		for envKey := range bridge.EnvLiterals {
			if !validEnvKeyRE.MatchString(envKey) {
				return fmt.Errorf("mcp_stdio %q has invalid env key %q", name, envKey)
			}
		}
		if bridge.IdleTimeout == "" {
			bridge.ParsedIdleTimeout = 10 * time.Minute
		} else {
			d, err := time.ParseDuration(bridge.IdleTimeout)
			if err != nil || d <= 0 {
				return fmt.Errorf("mcp_stdio %q has invalid idle_timeout %q", name, bridge.IdleTimeout)
			}
			bridge.ParsedIdleTimeout = d
		}
	}

	if p.SSH != nil {
		if len(p.SSH.Keys) == 0 {
			return errors.New("ssh grant requires at least one key name")
		}
		if !p.SSH.AllowUnbound && len(p.SSH.AllowedHostKeys) == 0 {
			return errors.New("ssh grant requires allowed_host_keys unless allow_unbound is true")
		}
	}

	if p.GitHub != nil {
		if strings.TrimSpace(p.GitHub.Secret) == "" {
			return errors.New("github grant requires a secret name")
		}
	}

	if p.AWS != nil {
		if strings.TrimSpace(p.AWS.Secret) == "" {
			return errors.New("aws grant requires a secret name")
		}
		if p.AWS.DurationSeconds != 0 && (p.AWS.DurationSeconds < 900 || p.AWS.DurationSeconds > 43200) {
			return fmt.Errorf("aws duration_seconds %d must be between 900 and 43200", p.AWS.DurationSeconds)
		}
		if len(p.AWS.SessionPolicy) > 0 {
			var check map[string]any
			if err := json.Unmarshal(p.AWS.SessionPolicy, &check); err != nil {
				return fmt.Errorf("aws session_policy must be valid JSON object: %w", err)
			}
		}
	}

	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type Loader struct {
	PoliciesDir string
	DirMapPath  string
}

func (l *Loader) Load(name string) (*Policy, error) {
	if !validPolicyNameRE.MatchString(name) {
		return nil, fmt.Errorf("invalid policy name %q", name)
	}
	path := filepath.Join(l.PoliciesDir, name+".json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrPolicyNotFound, name)
	}
	if err != nil {
		return nil, fmt.Errorf("read policy %q: %w", name, err)
	}
	p, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("policy %q: %w", name, err)
	}
	if p.Name != name {
		return nil, fmt.Errorf("policy file %q declares name %q", name, p.Name)
	}
	return p, nil
}

func (l *Loader) ListNames() ([]string, error) {
	entries, err := os.ReadDir(l.PoliciesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}
	slices.Sort(names)
	return names, nil
}

type dirBindings struct {
	Dirs map[string]string `json:"dirs"`
}

func (l *Loader) SaveDirPolicy(dir, policyName string) error {
	if !validPolicyNameRE.MatchString(policyName) {
		return fmt.Errorf("invalid policy name %q", policyName)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolved, err = filepath.Abs(dir)
		if err != nil {
			return err
		}
	}

	b, err := l.loadDirBindings()
	if err != nil {
		return err
	}
	b.Dirs[resolved] = policyName

	parent := filepath.Dir(l.DirMapPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(parent, ".dir-policies-*.tmp")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, l.DirMapPath); err != nil {
		return err
	}
	renamed = true
	return nil
}

func (l *Loader) ResolveDirPolicy(dir string) (string, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolved, err = filepath.Abs(dir)
		if err != nil {
			return "default", err
		}
	}
	b, err := l.loadDirBindings()
	if err != nil {
		return "default", err
	}
	cur := resolved
	for {
		if name, ok := b.Dirs[cur]; ok {
			return name, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return "default", nil
}

func (l *Loader) loadDirBindings() (dirBindings, error) {
	b := dirBindings{Dirs: make(map[string]string)}
	if l.DirMapPath == "" {
		return b, nil
	}
	raw, err := os.ReadFile(l.DirMapPath)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return dirBindings{Dirs: make(map[string]string)}, fmt.Errorf("decode dir bindings: %w", err)
	}
	if b.Dirs == nil {
		b.Dirs = make(map[string]string)
	}
	return b, nil
}
