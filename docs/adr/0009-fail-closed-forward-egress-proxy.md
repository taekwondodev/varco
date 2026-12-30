# Fail-closed forward egress proxy without interception

The data plane accepts `CONNECT` and absolute-form `http://` requests so a sandbox with no network interface can reach allowlisted public hosts, but it only relays bytes: TLS stays end-to-end and nothing is injected. Credentialed traffic keeps using `/llm`, `/mcp`, `/http`, `/github/token`, `/aws/credentials`, and `SSH_AUTH_SOCK`. Decided in [#1](https://github.com/taekwondodev/varco/issues/1).

- **Rejected, TLS interception:** it breaks end-to-end TLS and needs a CA trusted by the client.
- **Rejected, automatic proxy env:** `varco` never adds `HTTP_PROXY`/`HTTPS_PROXY` to session env, because that would silently reroute existing `varco <cmd>` children. Callers compose `HTTPS_PROXY=http://varco:$VARCO_TOKEN@<data-addr>`, for example through policy `env` templates.
- **Authentication:** only `Proxy-Authorization`, the header standard `HTTPS_PROXY` clients send. `Authorization` and `X-Api-Key` belong to the origin on a forwarded request, so the proxy never reads a token from them.
- **Anti-SSRF:** `varco` resolves targets on the host and checks every dialed address in `net.Dialer.Control`, not only the resolved answer, because a second resolution can rebind to a private address. The blocklist is hard-coded with no policy, flag, or env override. IPv4 embedded in NAT64 well-known-prefix and 6to4 addresses is extracted and checked instead of blocking those prefixes, because on IPv6-only networks DNS64 reaches IPv4-only hosts such as `github.com` only through `64:ff9b::/96`.
- **Accepted limit:** the allowlist is host- and port-level, and NAT64 with an operator-chosen prefix is not recognized; see [Accepted limits](../THREAT_MODEL.md#accepted-limits).
