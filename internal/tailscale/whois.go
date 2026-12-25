package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const DefaultLocalAPISocket = "/var/run/tailscaled.sock"

type PeerIdentity struct {
	LoginName string
	NodeName  string
	Tags      []string
}

type WhoIsClient struct {
	socketPath string
	httpClient *http.Client
}

func NewWhoIsClient(socketPath string) *WhoIsClient {
	if socketPath == "" {
		if env := os.Getenv("VARCO_TAILSCALE_SOCK"); env != "" {
			socketPath = env
		} else {
			socketPath = DefaultLocalAPISocket
		}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &WhoIsClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
	}
}

func (c *WhoIsClient) WhoIs(ctx context.Context, remoteAddr string) (PeerIdentity, error) {
	if strings.TrimSpace(remoteAddr) == "" {
		return PeerIdentity{}, errors.New("remote address is empty")
	}
	endpoint := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(remoteAddr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PeerIdentity{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("tailscale whois failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return PeerIdentity{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return PeerIdentity{}, fmt.Errorf("tailscale whois returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Node struct {
			ComputedName string   `json:"ComputedName"`
			Tags         []string `json:"Tags"`
		} `json:"Node"`
		UserProfile struct {
			LoginName string `json:"LoginName"`
		} `json:"UserProfile"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return PeerIdentity{}, fmt.Errorf("decode tailscale whois: %w", err)
	}
	return PeerIdentity{
		LoginName: parsed.UserProfile.LoginName,
		NodeName:  parsed.Node.ComputedName,
		Tags:      parsed.Node.Tags,
	}, nil
}

// Gate enforces Tailscale peer allowlisting on non-loopback requests.
// Entries in allowedPeers may be user LoginNames (e.g. "user@example.com")
// or Tailscale ACL tags (e.g. "tag:devbox").
type Gate struct {
	client       *WhoIsClient
	allowedPeers []string
}

func NewGate(client *WhoIsClient, allowedPeers []string) *Gate {
	cleaned := make([]string, 0, len(allowedPeers))
	for _, p := range allowedPeers {
		if t := strings.TrimSpace(p); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	return &Gate{
		client:       client,
		allowedPeers: cleaned,
	}
}

func (g *Gate) Authorize(ctx context.Context, remoteAddr string) (PeerIdentity, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return PeerIdentity{LoginName: "loopback"}, nil
	}
	if len(g.allowedPeers) == 0 {
		return PeerIdentity{}, errors.New("non-loopback access denied: no tailscale peers allowed")
	}
	if g.client == nil {
		return PeerIdentity{}, errors.New("tailscale whois client not configured")
	}

	peer, err := g.client.WhoIs(ctx, remoteAddr)
	if err != nil {
		return PeerIdentity{}, err
	}
	if peer.LoginName != "" && slices.Contains(g.allowedPeers, peer.LoginName) {
		return peer, nil
	}
	for _, tag := range peer.Tags {
		if slices.Contains(g.allowedPeers, tag) {
			return peer, nil
		}
	}
	return peer, fmt.Errorf("tailscale peer %q (%s) is not allowed", peer.LoginName, peer.NodeName)
}
