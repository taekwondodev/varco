package policy

import (
	"os"
	"path/filepath"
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
