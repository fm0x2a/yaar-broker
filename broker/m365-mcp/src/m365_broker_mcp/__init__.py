"""m365-broker-mcp: the m365-broker's verbs as MCP tools.

Runs as the agent's own uid, over stdio. It holds no token and makes no network call: every tool
call becomes one request on the broker's Unix socket, and the broker's answer comes back as the
tool result. The standard library only, so nothing else is installed into the agent's side."""

__version__ = "0.0.1"
