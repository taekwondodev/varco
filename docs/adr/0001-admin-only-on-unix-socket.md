# Control plane only on a 0600 Unix socket

Vault mutations, session creation and revocation, audit reads, and shutdown are served only over `<state-dir>/admin.sock` (mode `0600`), never on the TCP data plane. Filesystem permissions authenticate the operator without a second credential, while the data plane can be exposed over Tailscale and only ever carries session-scoped traffic.

- **Rejected:** admin endpoints on the data-plane listener behind a token. A leaked or brute-forced admin token would expose the vault to every network peer that can reach the data plane.
- **Consequence:** remote administration requires a shell on the host. Any change that serves an admin route over TCP must replace this decision, not extend it.
