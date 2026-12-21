# mcp-relay: keep a stdio MCP server over ssh usable through network drops

A stdio MCP server reached over ssh dies with the connection. When a laptop changes networks or sleeps, ssh exits, and
the MCP client shows the server as failed until someone restarts it. mcp-relay sits between the client and ssh (or any
command). When the command exits, the relay starts it again and redoes the MCP start-up, so the client keeps working.

```
  MCP client ──stdio──► mcp-relay ──stdio──► ssh … (forced command) ──► MCP server
```

## What it does on a drop

- **Calls in progress are never resent.** Each request still waiting for a reply gets a JSON-RPC error (-32001) saying
  the connection dropped and the outcome is unknown. The call may have gone through, and resending a write could do it
  twice. The agent should check before retrying, the same rule the broker applies after a 504.
- **It reconnects with backoff:** 1 s, doubling to 30 s, reset after a session that lasted a minute.
- **It replays the handshake.** The client's saved `initialize` request goes to the new session under the relay's own
  id. The relay swallows that reply and then sends the saved `notifications/initialized`. The client never sees a
  second initialize.
- **It holds calls made while the line is down** and sends them once the session is back. They were never sent, so
  that's safe. A call is sent late, up to `-giveup` (default 120 s) after it was made. After that, held calls get a
  JSON-RPC error (-32002) saying nothing was sent.
- It logs reconnects to stderr (clients usually keep this as the server's log) and never logs message content.

**Limits:**
- Session state beyond `initialize` isn't replayed. A server that keeps per-session state (resource subscriptions, for
  example) loses it on reconnect. The broker's MCP server keeps none.
- Requests a server sent to the client from a dropped session are dropped too.

## Use

```
mcp-relay [-giveup 120s] [-replay-timeout 30s] -- <command> [args...]
```

Put it in front of the ssh command in the client's MCP entry. With the keepalives, ssh notices a dead network within
about two minutes:

```json
{ "mcpServers": { "m365": {
    "command": "C:\\path\\to\\mcp-relay.exe",
    "args": ["--", "C:\\Windows\\System32\\OpenSSH\\ssh.exe", "-i", "<key>",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
             "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4",
             "-T", "<caller-user>@<broker-host>"] } } }
```

Claude Code: `claude mcp add m365 --scope user -- /path/to/mcp-relay ssh -i <key> … -T <caller-user>@<broker-host>`.

Nothing changes on the server: the key, its forced command and the caller account stay the same.

## Build

Go standard library only. To build reproducibly, build from a copy that isn't inside a git checkout, so no VCS stamp
goes in:

```
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o mcp-relay.exe .
go build -trimpath -o mcp-relay .
```

On Windows, ssh.exe starts with `CREATE_NO_WINDOW`, so no console window opens.

## Test

```
go build -trimpath -o mcp-relay . && mkdir -p wd && python3 -I test/drive.py ./mcp-relay wd
```

The test runs 12 checks against a fake server (`test/fake_server.py`):
- a dropped call is answered, never resent;
- the replayed initialize carries the relay's id and its reply is swallowed;
- recovery after two drops in a row;
- "not connected" after `-giveup` when the server can't be reached;
- a clean exit when the client closes stdin.
