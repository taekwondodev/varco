# Working on varco

## Objectives and anti-drift

- **Primary goal:** Keep long-lived credentials out of child processes and sandboxes with zero unnecessary friction on the daily CLI path (`varco <cmd>`).
- **Minimal dependencies:** Stay on the Go standard library for HTTP/SSE/WebSocket proxying, vault AEAD/HKDF, JWT, and AWS SigV4. Add an external module only when a protocol justifies it (`golang.org/x/crypto` in Slice 3 for SSH Agent).
- **Strict boundary:** `varco` is harness-neutral and never modifies external agent runtimes or their config files (`dev`, Pi, Claude Code).
- **Fail-closed defaults:** Reject unknown policy fields, missing routes, disallowed HTTP methods or paths, expired or revoked session tokens, and tampered vault records.

## Security invariants

- Never pass secrets via CLI arguments (`argv`) or log raw secret values, auth headers, or request/response bodies.
- All stored secret values must stay wrapped in `vault.Secret` (redacted `String`, `GoString`, `MarshalJSON`).
- Session tokens are stored only as SHA-256 hashes and verified in constant time.
- Control-plane routes live exclusively on the local `0600` Unix socket (`admin.sock`), never on TCP.

## Verification

Run `make check` (`go vet ./...`, `go test -race -count=1 ./...`, `go build ./cmd/varco`) before claiming work done.

## Reference map

[Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Specification](docs/SPEC.md)
