# Tailscale peer identity gates non-loopback data-plane requests

When the data plane listens on a non-loopback address (or `--tailscale-allow` is set), every request from a non-loopback peer must pass a `tailscaled` LocalAPI `WhoIs` check against the allowed logins or tags, before token authentication. Session tokens are bearer credentials, so network exposure adds peer identity as a second factor; with no allowed peers, non-loopback requests are denied.

- **Rejected:** exposing the data plane on a LAN or public address with token authentication alone.
- **Consequence:** a non-loopback deployment without Tailscale is not supported.
