# varco

A local, harness-neutral credential broker and secret-injecting proxy for developer and coding-agent sessions on macOS.

## Why

Running coding agents or isolated sandboxes should not require copying long-lived API keys, OpenAI OAuth refresh tokens, SSH private keys, GitHub PATs, MCP secrets, or AWS credentials into the session environment.

`varco` keeps long-lived credentials in one AEAD-encrypted local vault unlocked by a single master key in the macOS Keychain, and issues short-lived, revocable, policy-scoped session tokens to child processes and sandboxes.

## Features

- **LLM & Generic HTTP proxy** (`/llm/*`, `/http/*`): transparent HTTP/1.1 + HTTP/2 + SSE streaming pass-through with host-, path-, and method-bound secret injection.
- **OpenAI OAuth (`openai` only, experimental, see [below](#openai-sign-in-with-chatgpt-experimental)):** single-owner Sign in with ChatGPT PKCE flow + `singleflight` token refresh (Anthropic and Google consumer OAuth are explicitly excluded).
- **MCP credentials (`/mcp/*`):** remote HTTP/SSE MCP proxy (e.g. Linear) plus trusted-host `stdio -> Streamable HTTP` bridge (e.g. Google Workspace) keeping MCP secrets off the session side.
- **Scoped SSH Agent:** per-session `0600` Unix socket (`SSH_AUTH_SOCK`) verifying remote host keys via OpenSSH `session-bind@openssh.com`.
- **GitHub App tokens:** RS256 JWT minting 1h repo- and permission-scoped installation tokens + native `varco git-credential` helper.
- **AWS STS:** stdlib SigV4 `sts:AssumeRole` serving `AWS_CONTAINER_CREDENTIALS_FULL_URI` with inline session policies and `SourceIdentity`.
- **Forward egress proxy:** `CONNECT` and plain `http://` forwarding to a per-policy host/port allowlist for sandboxes without their own network, with end-to-end TLS, no injection, and private-address blocking.
- **Always-on Mac + Tailscale ready:** optional Tailscale `WhoIs` peer allowlist on non-loopback listeners and `varco -d` detached sessions.

## Requirements

- macOS only: the vault master key lives in the macOS Keychain (cgo required). Other platforms build but cannot open the vault.
- Go 1.27 or newer to build from source.

## Quick start

```sh
make check

# Start the daemon (or install it as a macOS LaunchAgent)
./varco up
./varco service install

# Validate policies against stored vault credentials
./varco check

# Stop the running daemon
./varco down

# Create a starter policy and bind it to the current directory
./varco init
./varco use default

# Store credentials (never via argv)
printf '%s' "$MY_TOKEN" | ./varco add linear-token --stdin
./varco add openai
./varco add gh-ssh --ssh ~/.ssh/id_ed25519
./varco add gh-app --github-app --app-id 12345 --installation-id 67890 --pem ~/app.pem
./varco add aws-ro --aws-role --role-arn arn:aws:iam::123456789012:role/ro --region eu-south-1

# Run any command with ephemeral session credentials only
./varco my-command --flag
./varco -p custom my-command

# Or mint a detached session for a remote/persistent sandbox
./varco -d -p default --ttl 8h

# Inspect and revoke active sessions
./varco ls
./varco stop --all
./varco log
```

## Forward egress proxy

Add an `egress` block to a policy (`allow_ports` defaults to `[443]`; `*.example.com` matches exactly one extra label):

```json
"egress": {"allow_hosts": ["github.com", "*.githubusercontent.com"], "allow_ports": [443]}
```

Point clients at the data plane with the session token as proxy credentials, for example through a policy `env` template: `"HTTPS_PROXY": "http://varco:$VARCO_TOKEN@127.0.0.1:7420"`. `varco` never sets proxy variables on its own. Denials return a JSON `error` reason: `407 proxy_auth_required` or a session reason, `429 rate_limit_exceeded`, `400 invalid_proxy_request`, `403 egress_not_allowed | host_not_allowed | port_not_allowed | ip_literal_not_allowed | blocked_address | tailscale_peer_denied`, and `502 dns_resolution_failed | upstream_dial_failed | upstream_request_failed`.

## OpenAI Sign in with ChatGPT (experimental)

`varco add openai` is experimental. `varco` is an independent project and is not affiliated with, sponsored, or endorsed by OpenAI. The feature uses OpenAI's documented Sign in with ChatGPT flow and is subject to the [Sign in with ChatGPT Terms](https://openai.com/policies/sign-in-with-chatgpt-terms/), the [Terms of Use](https://openai.com/policies/row-terms-of-use/), and the [Usage Policies](https://openai.com/policies/usage-policies/). Those terms limit plan usage to the connected application, and OpenAI has not confirmed that brokering requests for other local tools is permitted. Use it at your own risk, only with your own account on machines you control; requests count against your ChatGPT plan limits and OpenAI may suspend access. A Platform API key avoids these restrictions: store it under another name (`printf '%s' "$OPENAI_API_KEY" | varco add openai-key --stdin`, since `varco add openai` always starts the OAuth flow) and set that name as the `secret` of the `llm/openai` route. Tracked in [#2](https://github.com/taekwondodev/varco/issues/2).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): ownership boundaries, crypto design, dual-plane layout
- [Threat model](docs/THREAT_MODEL.md): trust boundary, invariants, and accepted limits
- [Security policy](SECURITY.md): how to report a vulnerability
- [Decisions](docs/adr/): architecture decision records (indexed in [Architecture](docs/ARCHITECTURE.md#decisions))
- [AGENTS.md](AGENTS.md): contributor agent instructions

## License

[MIT](LICENSE)
