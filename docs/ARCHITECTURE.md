# Architecture

`varco` is a dual-plane local credential broker written in Go with zero external dependencies in Slice 1.

## Ownership map

| Package | Responsibility |
| --- | --- |
| `internal/keychain` | Master KEK storage (`Security.framework` on macOS, in-memory provider for tests) |
| `internal/vault` | AEAD-encrypted secret store (HKDF-SHA256 + AES-256-GCM, atomic writes, redacted `Secret`) |
| `internal/policy` | Strict declarative policy loading, validation, and per-directory default bindings (`varco use`) |
| `internal/session` | Ephemeral session capabilities (SHA-256 hashed tokens, TTL, per-minute rate limits, revocation) |
| `internal/audit` | Append-only JSONL audit trail with strict metadata-only schema |
| `internal/proxy` | Transparent HTTP/1.1 + HTTP/2 + SSE + WebSocket reverse proxy for `/llm/`, `/mcp/`, and `/http/` |
| `internal/daemon` | Control plane (`admin.sock` 0600) and data plane (`127.0.0.1:7420` loopback) lifecycle |
| `cmd/varco` | Lean daily CLI (`varco <cmd>`, `varco -p <policy> <cmd>`, `up`, `add`, `ls`, `stop`, `log`, `use`) |

## Dual-plane layout

- **Control plane (`<state-dir>/admin.sock`, mode `0600`):** HTTP over Unix domain socket serving admin operations (`/v1/status`, `/v1/secrets`, `/v1/sessions`, `/v1/audit`). Never listens on TCP.
- **Data plane (`127.0.0.1:7420`, configurable via `VARCO_ADDR`):** Serves only credential-mediated traffic authenticated by an active session token:
  - `/llm/<route>/...`: Transparent streaming proxy (SSE `FlushInterval: -1`, WebSocket `101` passthrough, raw body bytes preserved) with static API key (Slice 1) or OpenAI OAuth token (Slice 2) injection.
  - `/mcp/<route>/...`: Remote Streamable HTTP / SSE MCP proxy with auth injection (Slice 1) and trusted-host stdio-to-HTTP MCP bridge (Slice 3).
  - `/http/<route>/...`: Generic host-bound HTTP secret injection constrained by exact origin, allowed path prefixes, and allowed HTTP methods.

## Vault cryptography

- One 32-byte KEK lives in macOS Keychain (`service="com.taekwondodev.varco"`, `account="vault-kek"`).
- Every vault write generates a fresh 32-byte random salt, derives a 32-byte AES-256-GCM key via `crypto/hkdf` (SHA-256, info `"varco-vault-v1"`), encrypts the JSON payload with AAD `"varco-vault-v1"`, and writes atomically (`O_CREAT|O_EXCL` temp file + `Sync` + `Rename`, mode `0600`).
- Because every write uses a unique HKDF-derived key, nonce exhaustion is structurally eliminated without external cryptographic dependencies.

## Future topology (always-on Mac + Tailscale)

The data plane is decoupled from the control plane and from CLI invocation. Moving `varco` to an always-on home Mac behind Tailscale requires only binding the data plane to the Tailscale interface with peer verification and adding `--detach` session lifetime (Slice 4), leaving the vault, policies, and adapters unchanged.
