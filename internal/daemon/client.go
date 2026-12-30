package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/session"
	"github.com/taekwondodev/varco/internal/vault"
)

type Client struct {
	socketPath string
	httpClient *http.Client
}

func NewClient(socketPath string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
		},
	}
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &out)
	return out, err
}

func (c *Client) Check(ctx context.Context) (CheckReport, error) {
	var out CheckReport
	err := c.do(ctx, http.MethodGet, "/v1/check", nil, &out)
	return out, err
}

func (c *Client) Shutdown(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/shutdown", nil, nil)
}

func (c *Client) SetSecret(ctx context.Context, name, value string) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets", setSecretRequest{Name: name, Value: value}, nil)
}

func (c *Client) SetOAuth(ctx context.Context, name string, cred vault.OAuthCredential) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/oauth", setOAuthRequest{
		Name:      name,
		Provider:  cred.Provider,
		ClientID:  cred.ClientID,
		TokenURL:  cred.TokenURL,
		RevokeURL: cred.RevokeURL,
		Resource:  cred.Resource,
		Access:    cred.Access.Expose(),
		Refresh:   cred.Refresh.Expose(),
		ExpiresAt: cred.ExpiresAt,
		Scopes:    cred.Scopes,
	}, nil)
}

func (c *Client) SetSSHKey(ctx context.Context, name, privateKeyPEM string) (string, error) {
	var out struct {
		Fingerprint string `json:"fingerprint"`
	}
	err := c.do(ctx, http.MethodPost, "/v1/secrets/ssh", setSSHKeyRequest{
		Name:          name,
		PrivateKeyPEM: privateKeyPEM,
	}, &out)
	return out.Fingerprint, err
}

func (c *Client) SetGitHubApp(ctx context.Context, name string, cred vault.GitHubAppCredential) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/github-app", setGitHubAppRequest{
		Name:           name,
		AppID:          cred.AppID,
		InstallationID: cred.InstallationID,
		PrivateKeyPEM:  cred.PrivateKeyPEM.Expose(),
		APIBaseURL:     cred.APIBaseURL,
	}, nil)
}

func (c *Client) SetAWSRole(ctx context.Context, name string, cred vault.AWSRoleCredential) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/aws-role", setAWSRoleRequest{
		Name:            name,
		AccessKeyID:     cred.AccessKeyID.Expose(),
		SecretAccessKey: cred.SecretAccessKey.Expose(),
		SessionToken:    cred.SessionToken.Expose(),
		RoleARN:         cred.RoleARN,
		Region:          cred.Region,
		Endpoint:        cred.Endpoint,
	}, nil)
}

func (c *Client) ListSecrets(ctx context.Context) ([]vault.EntryMeta, error) {
	var out []vault.EntryMeta
	err := c.do(ctx, http.MethodGet, "/v1/secrets", nil, &out)
	return out, err
}

func (c *Client) DeleteSecret(ctx context.Context, name string) (string, error) {
	var out struct {
		Warning string `json:"warning"`
	}
	err := c.do(ctx, http.MethodDelete, "/v1/secrets/"+name, nil, &out)
	return out.Warning, err
}

func (c *Client) CreateSession(ctx context.Context, policyName, ttl, label string) (session.Created, error) {
	var out session.Created
	err := c.do(ctx, http.MethodPost, "/v1/sessions", createSessionRequest{
		Policy: policyName,
		TTL:    ttl,
		Label:  label,
	}, &out)
	return out, err
}

func (c *Client) ListSessions(ctx context.Context) ([]session.Info, error) {
	var out []session.Info
	err := c.do(ctx, http.MethodGet, "/v1/sessions", nil, &out)
	return out, err
}

func (c *Client) RevokeSession(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/sessions/"+id, nil, nil)
}

func (c *Client) RevokeAll(ctx context.Context) (int, error) {
	var out struct {
		Revoked int `json:"revoked"`
	}
	err := c.do(ctx, http.MethodDelete, "/v1/sessions/all", nil, &out)
	return out.Revoked, err
}

func (c *Client) AuditTail(ctx context.Context, limit int) ([]audit.Event, error) {
	var out []audit.Event
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/audit?limit=%d", limit), nil, &out)
	return out, err
}

func (c *Client) do(ctx context.Context, method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://varco"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach varco daemon (%s): %w (start it with: varco up)", c.socketPath, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errBody) == nil && errBody.Error != "" {
			return fmt.Errorf("varco: %s", errBody.Error)
		}
		return fmt.Errorf("varco returned HTTP %d", resp.StatusCode)
	}
	if dst != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, dst); err != nil {
			return fmt.Errorf("decode daemon response: %w", err)
		}
	}
	return nil
}
