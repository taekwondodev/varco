# Mint short-lived credentials through native helpers

For GitHub and AWS, `varco` keeps the long-lived credential on the host and serves short-lived, scoped credentials through interfaces tools already consume: a GitHub App installation token (cached 1 hour, scoped to policy repositories and permissions) via `/github/token` and the `varco git-credential` helper, and `sts:AssumeRole` credentials via `AWS_CONTAINER_CREDENTIALS_FULL_URI`. Tools work without config changes, which keeps `varco` harness-neutral.

- **Rejected:** handing sessions a PAT or static access keys, which stay reusable for their full lifetime if a session leaks them.
- **Constraint:** SigV4 signing and the RS256 App JWT use the standard library, not the AWS or GitHub SDKs, to stay within the dependency budget in `AGENTS.md`.
