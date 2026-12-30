# Run stdio MCP servers on the trusted host

`mcp_stdio` servers run as host-side worker processes that receive their secrets as environment variables, and sessions reach them as Streamable HTTP under `/mcp/<name>` with only the session token. This keeps MCP secrets out of the sandbox, which is the project's primary goal, for servers that only speak `stdio`.

- **Accepted cost:** the worker runs with the host user's privileges, so a policy author must trust the configured `command`. Idle workers are reaped (`idle_timeout`, default 10 minutes).
- **Rejected:** launching the stdio server inside the sandbox, which requires handing it the secret.
