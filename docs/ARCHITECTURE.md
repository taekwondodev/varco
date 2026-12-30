# Architecture

`varco` is a dual-plane credential broker, secret-injecting proxy, and allowlisted egress proxy for macOS, written in Go with one direct external dependency (`golang.org/x/crypto` for SSH Agent protocol support).

## Ownership map

| Package | Responsibility |
| --- | --- |
| `internal/keychain` | Master KEK storage (`Security.framework` on macOS, in-memory provider for tests) |
| `internal/vault` | AEAD-encrypted secret store (HKDF-SHA256 + AES-256-GCM, atomic writes, redacted `Secret`, 5 credential kinds) |
| `internal/policy` | Strict declarative policy loading, validation, and per-directory default bindings (`varco use`) |
| `internal/session` | Ephemeral and detached session capabilities (SHA-256 hashed tokens, TTL, RPM limits, revocation cleanup hooks) |
| `internal/audit` | Append-only JSONL audit trail with strict metadata-only schema |
| `internal/oauth` | Single-owner OpenAI Sign in with ChatGPT OAuth (PKCE, JWKS `id_token` verification, issued `client_id` reuse, `singleflight` refresh, revocation on delete) |
| `internal/mcpbridge` | Trusted-host `stdio` to Streamable HTTP MCP worker bridge with host-only secret injection and idle reaping |
| `internal/sshagent` | Per-session `0600` Unix-socket SSH Agent verifying remote host keys via `session-bind@openssh.com` |
| `internal/github` | Stdlib RS256 GitHub App JWT and cached repo/permission-scoped installation token minter |
| `internal/awssts` | Stdlib SigV4 `sts:AssumeRole` broker serving native `AWS_CONTAINER_CREDENTIALS_FULL_URI` |
| `internal/tailscale` | Stdlib `tailscaled` LocalAPI `WhoIs` gate enforcing allowed logins/tags on non-loopback requests |
| `internal/service` | macOS LaunchAgent `.plist` rendering and `launchctl` bootstrap/bootout helpers |
| `internal/proxy` | Unified data-plane HTTP/SSE/WebSocket proxy, token-minting endpoints, and allowlisted forward egress proxy |
| `internal/daemon` | Control plane (`admin.sock` 0600) and data plane lifecycle, per-session SSH socket wiring, policy checks |
| `cmd/varco` | Lean daily CLI (`varco <cmd>`, `varco -d`) and admin subcommands |

## Dual-plane layout

- **Control plane (`<state-dir>/admin.sock`, mode `0600`):** HTTP over Unix domain socket serving admin operations (`/v1/status`, `/v1/secrets*`, `/v1/sessions`, `/v1/audit`). Never listens on TCP.
- **Data plane (`127.0.0.1:7420`, or Tailscale IP with `--tailscale-allow`):** Serves only traffic authenticated by an active session token (and Tailscale peer check for non-loopback callers):
  - `/llm/<route>/...`: Transparent streaming proxy (SSE `FlushInterval: -1`, raw encodings preserved) with static API key or single-owner OpenAI OAuth injection.
  - `/mcp/<route>/...`: Remote Streamable HTTP / SSE MCP proxy or trusted-host `mcp_stdio` JSON-RPC bridge.
  - `/http/<route>/...`: Generic host-bound HTTP secret injection constrained by origin, path prefixes, and methods.
  - `/github/token`: Cached 1h GitHub App installation token scoped to policy repositories and permissions.
  - `/aws/credentials`: Native `AWS_CONTAINER_CREDENTIALS_FULL_URI` JSON credentials backed by `sts:AssumeRole`.
  - Egress (`CONNECT host:port` or absolute-form `http://` request-URI, authenticated by `Proxy-Authorization`): forward proxy limited to the policy `egress` host/port allowlist, with no credential injection, host-side resolution, and a dial-time block on private, loopback, link-local, CGNAT, ULA, and multicast addresses (including IPv4 embedded in NAT64 and 6to4 addresses). Open tunnels are tracked per session and closed by session cleanup.
- **Per-session SSH Agent (`<state-dir>/ssh-<sid>.sock`, mode `0600`):** Bound strictly to one session lifecycle and removed automatically on revocation or expiry.

## Decisions

Architecture decision records live in [`docs/adr/`](adr/):

| ADR | Decision |
| --- | --- |
| [0001](adr/0001-admin-only-on-unix-socket.md) | Control plane only on a `0600` Unix socket |
| [0002](adr/0002-single-keychain-kek-file-vault.md) | One Keychain KEK over an AEAD file vault |
| [0003](adr/0003-ephemeral-hashed-session-tokens.md) | Ephemeral, hashed, in-memory session tokens |
| [0004](adr/0004-single-owner-oauth-refresh.md) | Single-owner OAuth refresh |
| [0005](adr/0005-mcp-stdio-bridge-on-host.md) | Run stdio MCP servers on the trusted host |
| [0006](adr/0006-ssh-agent-bound-to-host-keys.md) | Per-session SSH agent bound to destination host keys |
| [0007](adr/0007-mint-short-lived-cloud-credentials.md) | Mint short-lived GitHub and AWS credentials through native helpers |
| [0008](adr/0008-tailscale-peer-gate.md) | Tailscale peer identity gates non-loopback data-plane requests |
| [0009](adr/0009-fail-closed-forward-egress-proxy.md) | Fail-closed forward egress proxy without interception |

## Vault cryptography

- One 32-byte KEK lives in macOS Keychain (`service="com.taekwondodev.varco"`, `account="vault-kek"`).
- Every vault write generates a fresh 32-byte random salt, derives a 32-byte AES-256-GCM key via `crypto/hkdf` (SHA-256, info `"varco-vault-v1"`), encrypts the JSON payload with AAD `"varco-vault-v1"`, and writes atomically (`0600`).
