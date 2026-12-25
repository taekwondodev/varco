# Specification

All four vertical slices are implemented. External agent runtimes (`dev`, Pi, Claude Code) and their config files remain strictly out of scope; `varco` exposes standard protocols and environment variables only.

## Slice 1 (implemented)

- Core daemon with separated control plane (`admin.sock`, mode `0600`) and data plane (`127.0.0.1:7420`).
- macOS Keychain KEK (`Security.framework` cgo) + AEAD-encrypted local vault (`HKDF-SHA256` + `AES-256-GCM`, atomic writes, redacted `Secret` type).
- Strict JSON policy loader (`DisallowUnknownFields`) + per-directory policy preference (`varco use <policy>`).
- Ephemeral session store (256-bit `vrc_` tokens stored as SHA-256 hashes, TTL, per-minute rate cap, instant revocation).
- Append-only JSONL audit log (`allow` / `deny`, metadata only).
- Transparent HTTP/SSE/WebSocket reverse proxy covering `/llm/<route>`, `/mcp/<route>`, and `/http/<route>`.
- Lean CLI: `varco <cmd>`, `varco -p <policy> <cmd>`, `varco up`, `varco status`, `varco init`, `varco add`, `varco secrets`, `varco rm`, `varco use`, `varco ls`, `varco stop`, `varco log`.

## Slice 2 (implemented)

- Single-owner OpenAI OAuth (`openai` provider, official Sign in with ChatGPT flow on `auth.openai.com/api/accounts/{authorize,oauth/token}`, `dynamic_agent_client`, stable `ext_agent_host_id` UUID, `resource=https://api.openai.com/v1`).
- Browser PKCE callback on `127.0.0.1:1455` plus `--manual` callback URL paste for headless hosts (`varco add openai`).
- Per-credential `singleflight` OAuth token refresh with 3-minute expiry margin, cancellation-safe rotation persistence, and atomic vault writes.
- Anthropic and Google consumer OAuth are explicitly rejected in code.

## Slice 3 (implemented)

- Trusted-host MCP `stdio` to Streamable HTTP bridge (`internal/mcpbridge`) exposed under `/mcp/<name>` using the session token, with secrets injected only into the host-side worker process and automatic idle shutdown.
- Scoped SSH Agent proxy (`internal/sshagent`, `golang.org/x/crypto/ssh/agent`) on a per-session `0600` Unix socket (`SSH_AUTH_SOCK`), verifying remote host keys cryptographically via OpenSSH `session-bind@openssh.com` and unlinking the socket on revoke/expiry.
- GitHub App RS256 JWT installation token minter (`internal/github`, 1h cached token scoped by repositories/permissions) exposed at `/github/token` plus native `varco git-credential` helper.

## Slice 4 (implemented)

- Native AWS STS endpoint (`GET /aws/credentials`, `AWS_CONTAINER_CREDENTIALS_FULL_URI` + `AWS_CONTAINER_AUTHORIZATION_TOKEN`) using stdlib SigV4 `sts:AssumeRole` with inline session policies and `SourceIdentity` (`internal/awssts`).
- Tailscale peer identity gate (`internal/tailscale`) querying `tailscaled` LocalAPI `WhoIs` over Unix socket for non-loopback data-plane requests (`varco up --addr <ts-ip>:7420 --tailscale-allow <login|tag>`).
- Detached persistent sessions (`varco -d [-p <policy>] [--ttl 8h] [--json]`) for long-running remote or always-on Mac workflows.
