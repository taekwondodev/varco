# varco

A local, harness-neutral credential broker and secret-injecting proxy for developer and coding-agent sessions on macOS.

## Why

Running coding agents or isolated sandboxes should not require copying long-lived API keys, OAuth refresh tokens, SSH private keys, GitHub PATs, or cloud credentials into the session environment.

`varco` keeps long-lived secrets in a single AEAD-encrypted local vault unlocked by one master key in the macOS Keychain, and issues short-lived, revocable, policy-scoped session tokens to child processes and sandboxes.

## Quick start

```sh
make build

# Start the daemon (control plane on 0600 Unix socket, data plane on 127.0.0.1:7420)
./varco up

# Store a secret (reads from stdin, never argv)
printf '%s' "$MY_TOKEN" | ./varco add openai-api --stdin

# Save a policy for the current directory
./varco use default

# Run any command with ephemeral session credentials only
./varco env
./varco -p default my-command --flag

# Inspect and revoke active sessions
./varco ls
./varco stop --all
./varco log
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md): ownership boundaries, crypto design, dual-plane layout
- [Security](SECURITY.md): trust boundary, invariants, and accepted limits
- [Specification](docs/SPEC.md): slice roadmap and adapter interfaces
- [AGENTS.md](AGENTS.md): contributor agent instructions
