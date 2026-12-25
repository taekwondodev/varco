# Specification

`varco` is built in four independent vertical slices. External agent runtimes (`dev`, Pi, Claude Code) and their config files are strictly out of scope; `varco` exposes standard protocols and environment variables only.

## Slice 1 (implemented)

- Core daemon with separated control plane (`admin.sock`, mode `0600`) and data plane (`127.0.0.1:7420`).
- macOS Keychain KEK (`Security.framework` cgo) + AEAD-encrypted local vault (`HKDF-SHA256` + `AES-256-GCM`, atomic writes, redacted `Secret` type).
- Strict JSON policy loader (`DisallowUnknownFields`) + per-directory policy preference (`varco use <policy>`).
- Ephemeral session store (256-bit `vrc_` tokens stored as SHA-256 hashes, TTL, per-minute rate cap, instant revocation).
- Append-only JSONL audit log (`allow` / `deny`, metadata only).
- Transparent HTTP/SSE/WebSocket reverse proxy covering:
  - `/llm/<route>/...` (static API keys, e.g. OpenAI API, Anthropic API)
  - `/mcp/<route>/...` (remote Streamable HTTP / SSE MCP servers, e.g. Linear)
  - `/http/<route>/...` (generic host-bound secret injection with origin, path-prefix, and method enforcement)
- Lean CLI: `varco <cmd> [args...]`, `varco -p <policy> <cmd>`, `varco up`, `varco status`, `varco add`, `varco secrets`, `varco rm`, `varco use`, `varco ls`, `varco stop`, `varco log`.

## Slice 2 (planned)

- Single-owner OpenAI OAuth (`openai` provider, official Sign in with ChatGPT flow on `auth.openai.com/api/accounts/{authorize,oauth/token}`, `dynamic_agent_client`, stable `ext_agent_host_id` UUID, `resource=https://api.openai.com/v1`).
- Browser PKCE callback on `127.0.0.1:1455` plus manual callback URL paste for headless hosts.
- `singleflight` OAuth token refresh with 3-minute expiry margin and atomic vault persistence.
- Anthropic and Google consumer OAuth remain explicitly excluded.

## Slice 3 (planned)

- Trusted-host MCP `stdio` to Streamable HTTP bridge (e.g. `google-workspace`) exposed under `/mcp/<name>` using the session token.
- Scoped SSH Agent proxy (`golang.org/x/crypto/ssh/agent`) on a per-session Unix socket (`SSH_AUTH_SOCK`) verifying remote host keys via `session-bind@openssh.com`.
- GitHub App RS256 JWT installation token minter (1h TTL, per-repo scope) + `git-credential-helper`.

## Slice 4 (planned)

- Native AWS STS endpoint (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + `AWS_CONTAINER_AUTHORIZATION_TOKEN`) using stdlib SigV4 `sts:AssumeRole` with inline session policies and `SourceIdentity`.
- Tailscale data-plane binding with peer identity checks and `--detach` persistent sessions for an always-on home Mac.
