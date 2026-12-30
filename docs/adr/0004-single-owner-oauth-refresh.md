# Single-owner OAuth refresh

Each OAuth credential has exactly one refresher: concurrent requests share one `singleflight` refresh, and a refresh that has started is never cancelled when the caller aborts. The provider rotates the refresh token on every use, so a duplicate or abandoned refresh would invalidate the stored credential and force a new login.

- **Constraint:** only the `openai` provider (Sign in with ChatGPT) is supported. Anthropic and Google consumer OAuth credentials are rejected in code; the recorded scope is in [the provider OAuth invariant](../../SECURITY.md#security-invariants).
- **Consequence:** a refreshed credential is written to the vault before the new access token is returned, so callers never use a token whose rotated refresh token was not persisted.
