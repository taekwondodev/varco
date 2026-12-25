package service

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderWriteAndRemoveLaunchAgentPlist(t *testing.T) {
	cfg := LaunchAgentConfig{
		BinaryPath:     "/Users/test/.local/bin/varco",
		DataAddr:       "100.64.0.10:7420",
		TailscaleAllow: []string{"user@example.com", "tag:devbox"},
		StateDir:       "/tmp/varco-state",
		ConfigDir:      "/tmp/varco-config",
		LogPath:        "/tmp/varco-state/daemon.log",
	}

	raw, err := RenderPlist(cfg)
	if err != nil {
		t.Fatalf("RenderPlist: %v", err)
	}

	// Must be valid XML.
	var doc any
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("rendered plist is invalid XML: %v\n%s", err, string(raw))
	}

	text := string(raw)
	for _, want := range []string{
		"<string>com.taekwondodev.varco</string>",
		"<string>/Users/test/.local/bin/varco</string>",
		"<string>--addr</string>",
		"<string>100.64.0.10:7420</string>",
		"<string>--tailscale-allow</string>",
		"<string>user@example.com,tag:devbox</string>",
		"<key>KeepAlive</key>",
		"<key>RunAtLoad</key>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plist missing %q:\n%s", want, text)
		}
	}

	dir := t.TempDir()
	plistPath := filepath.Join(dir, "LaunchAgents", LaunchAgentLabel+".plist")
	if err := WritePlist(plistPath, cfg); err != nil {
		t.Fatalf("WritePlist: %v", err)
	}
	info, err := os.Stat(plistPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("plist perms = %o (err=%v), want 0644", info.Mode().Perm(), err)
	}
	if err := RemovePlist(plistPath); err != nil {
		t.Fatalf("RemovePlist: %v", err)
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("expected plist removed, got err=%v", err)
	}
}
