# Ephemeral, hashed, in-memory session tokens

Children and sandboxes receive only a 256-bit `vrc_` bearer token; the daemon keeps its SHA-256 digest in memory, compares in constant time, and never persists sessions. A daemon restart therefore revokes every session, and neither the session table nor the state directory holds a usable token.

- **Rejected:** persisting sessions across restarts, which would put replayable capability material on disk.
- **Consequence:** revocation deletes the session record, so a revoked token later authenticates as `unknown_session`, not `session_revoked`. Detached sessions (`varco -d`) also end with the daemon.
