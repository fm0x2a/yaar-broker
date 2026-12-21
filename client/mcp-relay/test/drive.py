"""Drive mcp-relay with a fake server and check the reconnect behaviour. argv: relay binary, workdir."""
import json, subprocess, sys, time, os, threading, queue
relay, wd = sys.argv[1], sys.argv[2]
logp = os.path.join(wd, "server.log"); open(logp, "w").close()
p = subprocess.Popen([relay, "-giveup", "3s", "--", sys.executable, os.path.join(os.path.dirname(__file__), "fake_server.py"), logp],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(os.path.join(wd, "relay.err"), "w"), text=True)
q = queue.Queue()
threading.Thread(target=lambda: [q.put(json.loads(l)) for l in p.stdout], daemon=True).start()
def send(o): p.stdin.write(json.dumps(o) + "\n"); p.stdin.flush()
def get(t=10): return q.get(timeout=t)
def call(i, name): send({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": {}}})
fails = []
def check(c, what): print(("PASS " if c else "FAIL ") + what); c or fails.append(what)

send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
r = get(); check(r.get("id") == 0 and "result" in r, "client's own initialize answered")
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
call(1, "a"); r = get(); check(r.get("id") == 1 and r["result"]["content"][0]["text"] == "ok a", "call before the drop")
call(2, "die"); r = get(); check(r.get("id") == 2 and r.get("error", {}).get("code") == -32001, "in-flight call at the drop gets outcome-unknown, not a resend")
call(3, "b"); r = get(); check(r.get("id") == 3 and r.get("result", {}).get("content", [{}])[0].get("text") == "ok b", "call after the drop works (queued, sent after reconnect)")
try: extra = q.get(timeout=1); check(False, f"no stray output (got {extra})")
except queue.Empty: check(True, "replayed initialize reply swallowed, nothing stray")
lines = open(logp).read().split("\n")
check(lines.count('initialize "mcp-relay-init-2"') == 1, "server saw the replayed initialize under the relay's id")
check(lines.count("notifications/initialized null") == 2, "initialized notification sent to both sessions")
check(sum(1 for l in lines if l.startswith("tools/call 2")) == 1, "the dropped call was never resent")
call(4, "hang_then_die"); r = get(); check(r.get("id") == 4 and r["error"]["code"] == -32001, "second drop handled too")
call(5, "c"); r = get(); check(r.get("id") == 5 and "result" in r, "and recovers again")
p.stdin.close(); p.wait(timeout=5); check(p.returncode == 0, "exits cleanly when the client closes stdin")
# A server that can't be started at all: the client's queued request gets "not connected" after -giveup.
p2 = subprocess.Popen([relay, "-giveup", "2s", "--", "/nonexistent/mcp-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL, text=True)
p2.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": {}}) + "\n"); p2.stdin.flush()
t0 = time.time(); r = json.loads(p2.stdout.readline())
check(r.get("id") == 9 and r["error"]["code"] == -32002 and 1.5 < time.time() - t0 < 6, "unreachable server: queued request answered 'not connected' after giveup")
p2.stdin.close(); p2.wait(timeout=5)
print("RESULT", "OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
