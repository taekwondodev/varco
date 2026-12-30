# Security Policy

## Supported versions

`varco` is pre-1.0. Security fixes land on `main` and in the latest release only; older releases are not patched.

## Reporting a vulnerability

Do not open a public issue, pull request, or discussion for a suspected vulnerability.

Report it privately with GitHub [private vulnerability reporting](https://github.com/taekwondodev/varco/security/advisories/new) (**Security → Report a vulnerability**). Include:

- the affected version or commit;
- the affected component (for example vault, session tokens, data-plane proxy, SSH agent, OAuth refresh, GitHub App or AWS STS broker);
- steps to reproduce or a proof of concept;
- the impact you expect.

Never include real credentials, tokens, or vault files in a report. Use test values or redact them.

## What to expect

`varco` is maintained by one person on a best-effort basis. Reports are triaged and fixed privately in the advisory. Once a fix is available, a GitHub Security Advisory is published, crediting the reporter if they want credit.

## Scope

In scope: anything that breaks a [security invariant](docs/THREAT_MODEL.md#security-invariants), such as a secret reaching a child process, log, or audit record, a session token working after expiry or revocation, a request reaching a host, path, or method its policy does not allow, or control-plane access over TCP.

Out of scope:

- the [accepted limits](docs/THREAT_MODEL.md#accepted-limits) of the threat model, such as another process running as the same macOS user reading `admin.sock` or the Keychain item;
- vulnerabilities in upstream services or third-party dependencies themselves (report those upstream; a report on how `varco` uses them is in scope).
