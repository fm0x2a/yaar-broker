"""A tiny stdio MCP-like server for testing mcp-relay. Logs every method it sees to argv[1]."""
import json, sys, time
log = open(sys.argv[1], "a", buffering=1)
for line in sys.stdin:
    m = json.loads(line)
    log.write(f"{m.get('method')} {json.dumps(m.get('id'))}\n")
    if m.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"}}}), flush=True)
    elif m.get("method") == "tools/call":
        name = m["params"]["name"]
        if name == "die":
            sys.exit(1)
        if name == "hang_then_die":
            time.sleep(0.5); sys.exit(1)
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "ok " + name}]}}), flush=True)
