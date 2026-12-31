# Threat model

`varco` is a credential broker, secret-injecting proxy, and allowlisted egress proxy for macOS, designed to run on a developer Mac or a dedicated always-on Mac over Tailscale.

## Trust boundary

- **Trusted host side:** The `varco` daemon, the macOS login Keychain holding the single master Key Encryption Key (KEK), the `0600` encrypted vault file, and the `0600` control-plane Unix socket (`admin.sock`).
- **Untrusted / constrained session side:** Child processes and future sandboxes that receive only an ephemeral `VARCO_TOKEN` (and policy-declared env bindings mapped to that token) pointing to the data-plane proxy.

## Security invariants

1. **Single master key in macOS Keychain:** `varco` stores one 32-byte KEK in the macOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). All vault files are encrypted with AES-256-GCM using a fresh 32-byte random salt and per-write HKDF-SHA256 derived key, authenticated with versioned AAD.
2. **No secrets in child environments or logs:** Child processes only receive ephemeral session tokens. `vault.Secret` redacts `String()`, `GoString()`, and `MarshalJSON()`. Audit records log metadata only (`ts`, `session_id`, `policy`, `adapter`, `route`, `method`, `target`, `decision`, `reason`, `status`, `latency_ms`, and on egress `bytes_up`/`bytes_down` counts).
3. **Hashed session storage:** Session tokens are 256-bit random values prefixed with `vrc_`. The daemon retains only their SHA-256 digest and verifies lookups in constant time.
4. **Control plane isolation:** Vault mutations, session creation/revocation, and audit reads are served exclusively over the local `0600` Unix socket, never on the TCP data plane.
5. **Host-bound secret injection:** Outbound requests are forwarded only to policy-declared upstream origins, allowed path prefixes (after lexical normalization and traversal rejection), and allowed HTTP methods. Redirects are never auto-followed by the proxy so injected headers cannot leak to a third-party host.
6. **Provider OAuth policy:** Only OpenAI Sign in with ChatGPT (`openai` provider) is in scope for consumer subscription OAuth, using single-owner `singleflight` refresh and transparent pass-through. Anthropic and Google consumer OAuth are explicitly out of scope.
7. **No injection on egress:** The forward egress proxy (`CONNECT` and absolute-form `http://`) only relays bytes to policy-allowlisted hosts and ports. It never injects a credential, never intercepts TLS, strips `Proxy-Authorization`, `X-Varco-Token`, and hop-by-hop headers from forwarded requests, and never follows redirects. Credentialed traffic stays on `/llm`, `/mcp`, `/http`, `/github/token`, `/aws/credentials`, and `SSH_AUTH_SOCK`.
8. **Anti-SSRF egress:** `varco` resolves egress targets on the host, rejects IP-literal targets, and checks every dialed socket address (after unmapping IPv4-mapped IPv6) in `net.Dialer.Control` against a hard-coded blocklist: `0.0.0.0/8`, `127.0.0.0/8`, `::/128`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10`, `100.64.0.0/10`, `fc00::/7`, `::/96` (IPv4-compatible), `64:ff9b:1::/48` (local-use NAT64), and multicast. IPv4 addresses embedded in NAT64 well-known-prefix (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are extracted and checked against the same list, so a DNS64-synthesized `64:ff9b::a00:5` is blocked while public IPv4-only hosts stay reachable on IPv6-only networks. There is no policy, flag, or env override, and egress dials ignore `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`.

## Accepted limits

- **Same-account local processes:** On a single macOS account without OS isolation, another process running as the same user can connect to `admin.sock` or read the Keychain item. Full process isolation comes when sessions run inside separate sandboxes or a dedicated host.
- **Go garbage collector memory lifetime:** Go does not guarantee deterministic physical zeroing of heap buffers across GC copies. `varco` zeroes sensitive byte slices on release as best effort and relies on host-side trust plus encrypted-at-rest storage.
- **In-session capability abuse:** While a session is active, the holder can exercise the routes granted by its policy within its TTL and rate cap. Use narrow policies, short TTLs, and `varco stop` to bound blast radius. The egress allowlist is host- and port-level only: a session can send any bytes to an allowed host (for example, push to any repository on an allowlisted `github.com`).
- **Network-specific NAT64 prefixes:** On a DNS64/NAT64 network that uses an operator-chosen prefix instead of `64:ff9b::/96`, a synthesized address for an allowlisted name with a private A record looks like ordinary global IPv6 and is not recognized as embedding IPv4. Exploiting it needs both such a network and a private or attacker-controlled record on an allowlisted name.
