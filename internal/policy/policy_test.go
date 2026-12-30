package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseAndValidate(t *testing.T) {
	raw := []byte(`{
		"name": "default",
		"default_ttl": "2h",
		"rate_limit_rpm": 60,
		"env": {
			"OPENAI_API_KEY": "$VARCO_TOKEN",
			"OPENAI_BASE_URL": "$VARCO_URL/llm/openai"
		},
		"routes": {
			"llm/openai": {
				"target": "https://api.openai.com/v1",
				"secret": "openai-api",
				"methods": ["GET", "POST"],
				"path_prefixes": ["/responses"]
			},
			"http/local-test": {
				"target": "http://127.0.0.1:9999",
				"secret": "local-key",
				"auth_header": "X-Api-Key",
				"methods": ["GET"]
			}
		}
	}`)

	p, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	r := p.Routes["llm/openai"]
	if r.ResolvedAuthHeader() != "Authorization" || r.ResolvedAuthPrefix() != "Bearer " {
		t.Fatalf("unexpected default auth header/prefix: %q / %q", r.ResolvedAuthHeader(), r.ResolvedAuthPrefix())
	}
	if !r.AllowsPath("/responses") || !r.AllowsPath("/responses/123") || r.AllowsPath("/responses-other") {
		t.Fatal("unexpected path prefix matching behavior")
	}

	localRoute := p.Routes["http/local-test"]
	if localRoute.ResolvedAuthHeader() != "X-Api-Key" || localRoute.ResolvedAuthPrefix() != "" {
		t.Fatalf("unexpected custom auth header/prefix: %q / %q", localRoute.ResolvedAuthHeader(), localRoute.ResolvedAuthPrefix())
	}
}

func TestParseRejectsInvalidPolicies(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "unknown field",
			raw:  `{"name":"default","bogus":true,"routes":{"llm/a":{"target":"https://api.openai.com","secret":"k"}}}`,
		},
		{
			name: "insecure non-loopback http",
			raw:  `{"name":"default","routes":{"http/a":{"target":"http://example.com","secret":"k"}}}`,
		},
		{
			name: "userinfo in target",
			raw:  `{"name":"default","routes":{"http/a":{"target":"https://user:pass@example.com","secret":"k"}}}`,
		},
		{
			name: "path prefix traversal",
			raw:  `{"name":"default","routes":{"http/a":{"target":"https://example.com","secret":"k","path_prefixes":["/a/../b"]}}}`,
		},
		{
			name: "invalid adapter",
			raw:  `{"name":"default","routes":{"ssh/a":{"target":"https://example.com","secret":"k"}}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseEgressGrant(t *testing.T) {
	p, err := Parse([]byte(`{"name":"egress-only","egress":{"allow_hosts":["GitHub.com.","*.Example.com"]}}`))
	if err != nil {
		t.Fatalf("egress-only policy should load: %v", err)
	}
	if !slices.Equal(p.Egress.AllowPorts, []int{443}) {
		t.Fatalf("allow_ports = %v, want default [443]", p.Egress.AllowPorts)
	}
	if !slices.Equal(p.Egress.AllowHosts, []string{"github.com", "*.example.com"}) {
		t.Fatalf("allow_hosts not normalized: %v", p.Egress.AllowHosts)
	}

	p, err = Parse([]byte(`{"name":"ports","egress":{"allow_hosts":["github.com"],"allow_ports":[443,80]}}`))
	if err != nil {
		t.Fatalf("explicit ports should load: %v", err)
	}
	if !p.Egress.AllowsPort(80) || !p.Egress.AllowsPort(443) || p.Egress.AllowsPort(8443) {
		t.Fatalf("unexpected port matching for %v", p.Egress.AllowPorts)
	}

	none, err := Parse([]byte(`{"name":"plain","routes":{"llm/a":{"target":"https://api.openai.com","secret":"k"}}}`))
	if err != nil || none.Egress != nil {
		t.Fatalf("policy without egress: err=%v egress=%v", err, none.Egress)
	}
}

func TestEgressHostMatching(t *testing.T) {
	g := &EgressGrant{AllowHosts: []string{"github.com", "*.example.com"}}
	cases := map[string]bool{
		"github.com":       true,
		"GitHub.com.":      true,
		"github.com..":     false,
		"api.github.com":   false,
		"a.example.com":    true,
		"A.Example.COM.":   true,
		"example.com":      false,
		"a.b.example.com":  false,
		".example.com":     false,
		"*.example.com":    false,
		"evil-example.com": false,
	}
	for host, want := range cases {
		if got := g.AllowsHost(host); got != want {
			t.Errorf("AllowsHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseRejectsInvalidEgress(t *testing.T) {
	cases := []struct {
		name    string
		egress  string
		wantMsg string
	}{
		{"unknown key", `{"allow_hosts":["github.com"],"allow_paths":["/"]}`, "allow_paths"},
		{"missing allow_hosts", `{"allow_ports":[443]}`, "allow_hosts"},
		{"empty allow_hosts", `{"allow_hosts":[]}`, "allow_hosts"},
		{"bare wildcard", `{"allow_hosts":["*"]}`, `"*"`},
		{"inner wildcard", `{"allow_hosts":["a.*.example.com"]}`, `"a.*.example.com"`},
		{"double wildcard", `{"allow_hosts":["*.*.example.com"]}`, `"*.*.example.com"`},
		{"partial wildcard label", `{"allow_hosts":["*foo.example.com"]}`, `"*foo.example.com"`},
		{"wildcard tld", `{"allow_hosts":["*.com"]}`, `"*.com"`},
		{"scheme", `{"allow_hosts":["https://github.com"]}`, `"https://github.com"`},
		{"port", `{"allow_hosts":["github.com:443"]}`, `"github.com:443"`},
		{"path", `{"allow_hosts":["github.com/org"]}`, `"github.com/org"`},
		{"userinfo", `{"allow_hosts":["user@github.com"]}`, `"user@github.com"`},
		{"ipv4 literal", `{"allow_hosts":["1.2.3.4"]}`, `"1.2.3.4"`},
		{"ipv6 literal", `{"allow_hosts":["::1"]}`, `"::1"`},
		{"bracketed ipv6", `{"allow_hosts":["[::1]"]}`, `"[::1]"`},
		{"numeric tld", `{"allow_hosts":["127.1"]}`, `"127.1"`},
		{"empty entry", `{"allow_hosts":[""]}`, `""`},
		{"empty allow_ports", `{"allow_hosts":["github.com"],"allow_ports":[]}`, "allow_ports"},
		{"port zero", `{"allow_hosts":["github.com"],"allow_ports":[0]}`, "allow_ports entry 0"},
		{"port too large", `{"allow_hosts":["github.com"],"allow_ports":[65536]}`, "allow_ports entry 65536"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(`{"name":"bad","egress":` + tc.egress + `}`))
			if err == nil {
				t.Fatalf("expected error for egress %s", tc.egress)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("error %q does not name offending entry %q", err, tc.wantMsg)
			}
		})
	}
}

func TestDirPolicyResolutionWalksParents(t *testing.T) {
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	subDir := filepath.Join(repoDir, "cmd", "app")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	loader := &Loader{
		PoliciesDir: filepath.Join(dir, "policies"),
		DirMapPath:  filepath.Join(dir, "dir-policies.json"),
	}
	if err := loader.SaveDirPolicy(repoDir, "rs-auth"); err != nil {
		t.Fatalf("SaveDirPolicy: %v", err)
	}

	got, err := loader.ResolveDirPolicy(subDir)
	if err != nil {
		t.Fatalf("ResolveDirPolicy: %v", err)
	}
	if got != "rs-auth" {
		t.Fatalf("got policy %q, want rs-auth", got)
	}
}
