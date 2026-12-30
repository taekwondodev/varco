# Per-session SSH agent bound to destination host keys

Each SSH-enabled session gets its own `0600` agent socket, removed on revoke or expiry, and the agent signs only for connections whose OpenSSH `session-bind@openssh.com` binding names an allowed host key. Without the binding check, any process holding the socket could use the key to authenticate to any host.

- **Constraint:** a policy must list `allowed_host_keys` unless it sets `allow_unbound: true`, which accepts unbound signatures and gives up the destination check.
- **Dependency:** this is the reason for the one external module, `golang.org/x/crypto`, for the SSH agent protocol.
