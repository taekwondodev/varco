# Working on varco

## Objectives and anti-drift

- **Primary goal:** Keep long-lived credentials out of child processes and sandboxes with zero unnecessary friction on the daily CLI path (`varco <cmd>`).
- **Minimal dependencies:** Stay on the Go standard library for HTTP/SSE/WebSocket proxying, vault AEAD/HKDF, JWT, and AWS SigV4. Add an external module only when a protocol justifies it; today the only direct one is `golang.org/x/crypto` for the SSH Agent.
- **Strict boundary:** `varco` is harness-neutral and never modifies external agent runtimes or their config files (`dev`, Pi, Claude Code).
- **Fail-closed defaults:** Reject unknown policy fields, missing routes, disallowed HTTP methods or paths, expired or revoked session tokens, and tampered vault records.

## Secret handling

- Never pass secrets via CLI arguments (`argv`) or log raw secret values, auth headers, or request/response bodies.
- Preserve the invariants in [the threat model](docs/THREAT_MODEL.md#security-invariants) (redacted `vault.Secret`, hashed session tokens, `admin.sock`-only control plane).

## Reference map

[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security policy](SECURITY.md) · [Specification](docs/SPEC.md)
