# Architecture

`varco` is a dual-plane local credential broker written in Go with one direct external dependency (`golang.org/x/crypto` for SSH Agent protocol support).

## Ownership map

| Package | Responsibility |
| --- | --- |
| `internal/keychain` | Master KEK storage (`Security.framework` on macOS, in-memory provider for tests) |
| `internal/vault` | AEAD-encrypted secret store (HKDF-SHA256 + AES-256-GCM, atomic writes, redacted `Secret`, 5 credential kinds) |
| `internal/policy` | Strict declarative policy loading, validation, and per-directory default bindings (`varco use`) |
| `internal/session` | Ephemeral and detached session capabilities (SHA-256 hashed tokens, TTL, RPM limits, revocation cleanup hooks) |
| `internal/audit` | Append-only JSONL audit trail with strict metadata-only schema |
| `internal/oauth` | Single-owner OpenAI Sign in with ChatGPT OAuth (PKCE + manual paste + `singleflight` refresh) |
| `internal/mcpbridge` | Trusted-host `stdio` to Streamable HTTP MCP worker bridge with host-only secret injection and idle reaping |
| `internal/sshagent` | Per-session `0600` Unix-socket SSH Agent verifying remote host keys via `session-bind@openssh.com` |
| `internal/github` | Stdlib RS256 GitHub App JWT and cached repo/permission-scoped installation token minter |
| `internal/awssts` | Stdlib SigV4 `sts:AssumeRole` broker serving native `AWS_CONTAINER_CREDENTIALS_FULL_URI` |
| `internal/tailscale` | Stdlib `tailscaled` LocalAPI `WhoIs` gate enforcing allowed logins/tags on non-loopback requests |
| `internal/service` | macOS LaunchAgent `.plist` rendering and `launchctl` bootstrap/bootout helpers |
| `internal/proxy` | Unified data-plane HTTP/SSE/WebSocket proxy and token-minting endpoints |
| `internal/daemon` | Control plane (`admin.sock` 0600) and data plane lifecycle, per-session SSH socket wiring, policy checks |
| `cmd/varco` | Lean daily CLI (`varco <cmd>`, `varco -d`, `up`, `down`, `check`, `service`, `add`, `ls`, `stop`, `log`, `use`, `git-credential`) |

## Dual-plane layout

- **Control plane (`<state-dir>/admin.sock`, mode `0600`):** HTTP over Unix domain socket serving admin operations (`/v1/status`, `/v1/secrets*`, `/v1/sessions`, `/v1/audit`). Never listens on TCP.
- **Data plane (`127.0.0.1:7420`, or Tailscale IP with `--tailscale-allow`):** Serves only credential-mediated traffic authenticated by an active session token (and Tailscale peer check for non-loopback callers):
  - `/llm/<route>/...`: Transparent streaming proxy (SSE `FlushInterval: -1`, raw encodings preserved) with static API key or single-owner OpenAI OAuth injection.
  - `/mcp/<route>/...`: Remote Streamable HTTP / SSE MCP proxy or trusted-host `mcp_stdio` JSON-RPC bridge.
  - `/http/<route>/...`: Generic host-bound HTTP secret injection constrained by origin, path prefixes, and methods.
  - `/github/token`: Cached 1h GitHub App installation token scoped to policy repositories and permissions.
  - `/aws/credentials`: Native `AWS_CONTAINER_CREDENTIALS_FULL_URI` JSON credentials backed by `sts:AssumeRole`.
- **Per-session SSH Agent (`<state-dir>/ssh-<sid>.sock`, mode `0600`):** Bound strictly to one session lifecycle and removed automatically on revocation or expiry.

## Vault cryptography

- One 32-byte KEK lives in macOS Keychain (`service="com.taekwondodev.varco"`, `account="vault-kek"`).
- Every vault write generates a fresh 32-byte random salt, derives a 32-byte AES-256-GCM key via `crypto/hkdf` (SHA-256, info `"varco-vault-v1"`), encrypts the JSON payload with AAD `"varco-vault-v1"`, and writes atomically (`0600`).
