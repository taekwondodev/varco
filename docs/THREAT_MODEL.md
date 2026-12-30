# Threat model

`varco` is a single-user local credential broker for macOS, designed to run locally today and on a dedicated always-on home Mac over Tailscale in the future.

## Trust boundary

- **Trusted host side:** The `varco` daemon, the macOS login Keychain holding the single master Key Encryption Key (KEK), the `0600` encrypted vault file, and the `0600` control-plane Unix socket (`admin.sock`).
- **Untrusted / constrained session side:** Child processes and future sandboxes that receive only an ephemeral `VARCO_TOKEN` (and policy-declared env bindings mapped to that token) pointing to the data-plane proxy.

## Security invariants

1. **Single master key in macOS Keychain:** `varco` stores one 32-byte KEK in the macOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). All vault files are encrypted with AES-256-GCM using a fresh 32-byte random salt and per-write HKDF-SHA256 derived key, authenticated with versioned AAD.
2. **No secrets in child environments or logs:** Child processes only receive ephemeral session tokens. `vault.Secret` redacts `String()`, `GoString()`, and `MarshalJSON()`. Audit records log metadata only (`ts`, `session_id`, `policy`, `adapter`, `route`, `method`, `target`, `decision`, `reason`, `status`, `latency_ms`).
3. **Hashed session storage:** Session tokens are 256-bit random values prefixed with `vrc_`. The daemon retains only their SHA-256 digest and verifies lookups in constant time.
4. **Control plane isolation:** Vault mutations, session creation/revocation, and audit reads are served exclusively over the local `0600` Unix socket, never on the TCP data plane.
5. **Host-bound secret injection:** Outbound requests are forwarded only to policy-declared upstream origins, allowed path prefixes (after lexical normalization and traversal rejection), and allowed HTTP methods. Redirects are never auto-followed by the proxy so injected headers cannot leak to a third-party host.
6. **Provider OAuth policy:** Only OpenAI Sign in with ChatGPT (`openai` provider) is in scope for consumer subscription OAuth (Slice 2), using single-owner `singleflight` refresh and transparent pass-through. Anthropic and Google consumer OAuth are explicitly out of scope.

## Accepted limits

- **Same-account local processes:** On a single macOS account without OS isolation, another process running as the same user can connect to `admin.sock` or read the Keychain item. Full process isolation comes when sessions run inside separate sandboxes or a dedicated host.
- **Go garbage collector memory lifetime:** Go does not guarantee deterministic physical zeroing of heap buffers across GC copies. `varco` zeroes sensitive byte slices on release as best effort and relies on host-side trust plus encrypted-at-rest storage.
- **In-session capability abuse:** While a session is active, the holder can exercise the routes granted by its policy within its TTL and rate cap. Use narrow policies, short TTLs, and `varco stop` to bound blast radius.
