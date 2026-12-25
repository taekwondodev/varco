package tailscale

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestTailscaleWhoIsGate(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vrc-ts-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "ts.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen mock tailscaled: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			addr := r.URL.Query().Get("addr")
			switch addr {
			case "100.64.0.10:5555":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Node":        map[string]any{"ComputedName": "macbook"},
					"UserProfile": map[string]any{"LoginName": "davide@example.com"},
				})
			case "100.64.0.11:5555":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Node":        map[string]any{"ComputedName": "sandbox-1", "Tags": []string{"tag:devbox"}},
					"UserProfile": map[string]any{"LoginName": "tagged-devices"},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Node":        map[string]any{"ComputedName": "stranger"},
					"UserProfile": map[string]any{"LoginName": "stranger@evil.com"},
				})
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	gate := NewGate(NewWhoIsClient(sock), []string{"davide@example.com", "tag:devbox"})

	// Loopback always passes locally.
	if _, err := gate.Authorize(context.Background(), "127.0.0.1:4321"); err != nil {
		t.Fatalf("expected loopback allowed, got %v", err)
	}
	// Allowed login passes.
	if _, err := gate.Authorize(context.Background(), "100.64.0.10:5555"); err != nil {
		t.Fatalf("expected allowed login, got %v", err)
	}
	// Allowed tag passes.
	if _, err := gate.Authorize(context.Background(), "100.64.0.11:5555"); err != nil {
		t.Fatalf("expected allowed tag, got %v", err)
	}
	// Unknown peer is denied fail-closed.
	if _, err := gate.Authorize(context.Background(), "100.64.0.99:5555"); err == nil {
		t.Fatal("expected unknown tailscale peer to be denied")
	}
}
