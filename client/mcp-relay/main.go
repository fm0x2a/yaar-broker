// mcp-relay: keep a stdio MCP server that runs over ssh (or any command) usable across dropped connections.
//
//	mcp-relay [-giveup 120s] [-replay-timeout 30s] -- <command> [args...]
//
// The MCP client (Claude Desktop, Claude Code, Hermes...) starts mcp-relay instead of ssh. mcp-relay starts the
// command and copies newline-delimited JSON-RPC both ways. When the command exits (ssh gives up on a dead network),
// mcp-relay:
//
//   - answers every request still waiting for a reply with an error saying the outcome is unknown. It never
//     resends one: the call may have gone through, and resending a write could do it twice;
//   - starts the command again, with backoff (1 s doubling to 30 s);
//   - replays the client's saved initialize request under its own id, swallows that reply, and sends the saved
//     notifications/initialized, so the new server session is ready without the client knowing;
//   - then sends the requests the client made while the line was down (never sent, so safe to send).
//
// Requests queued longer than -giveup are answered with a "not connected" error so the client doesn't hang.
// Nothing about authentication changes: the command (ssh, its key and the server's forced command) is the same.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

const relayInitPrefix = "mcp-relay-init-"

type msg struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
}

type session struct {
	cmd *exec.Cmd
	in  chan []byte // lines to the server
	out chan []byte // lines from the server; closed at EOF
}

type relay struct {
	argv          []string
	giveup        time.Duration
	replayTimeout time.Duration

	stdout io.Writer

	initReq  []byte // the client's initialize request, as sent
	initNote []byte // the client's notifications/initialized

	sess      *session
	replaying string // the relay's own initialize id while a replay waits for its reply
	replayDue time.Time
	inflight  map[string]json.RawMessage // requests sent to the current session, not yet answered
	pending   [][]byte                   // client lines waiting for a ready session
	downSince time.Time
	backoff   time.Duration
	nextTry   time.Time
	started   time.Time
	attempts  int
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "mcp-relay %s: %s\n", time.Now().UTC().Format("15:04:05Z"), fmt.Sprintf(format, a...))
}

func readLines(r io.Reader, ch chan<- []byte) {
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				line = append(line, '\n')
			}
			ch <- line
		}
		if err != nil {
			close(ch)
			return
		}
	}
}

func (r *relay) emit(line []byte) {
	if _, err := r.stdout.Write(line); err != nil {
		logf("client stdout closed: %v", err)
		os.Exit(0)
	}
}

func (r *relay) errorReply(id json.RawMessage, code int, text string) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": text}})
	r.emit(append(b, '\n'))
}

func (r *relay) ready() bool { return r.sess != nil && r.replaying == "" }

func (r *relay) send(line []byte) {
	var m msg
	if json.Unmarshal(line, &m) == nil && m.Method != "" && len(m.ID) > 0 {
		r.inflight[string(m.ID)] = m.ID
	}
	r.sess.in <- line
}

func (r *relay) fromClient(line []byte) {
	var m msg
	if json.Unmarshal(line, &m) == nil {
		switch m.Method {
		case "initialize":
			r.initReq = append([]byte(nil), line...)
		case "notifications/initialized":
			r.initNote = append([]byte(nil), line...)
		}
		if m.Method == "" && len(m.ID) > 0 && !r.ready() {
			// A reply to a request from a server session that is gone: nobody is waiting for it.
			return
		}
	}
	if r.ready() {
		r.send(line)
		return
	}
	if len(r.pending) == 0 && r.downSince.IsZero() {
		r.downSince = time.Now()
	}
	r.pending = append(r.pending, line)
}

func (r *relay) fromServer(line []byte) {
	var m msg
	if json.Unmarshal(line, &m) == nil && m.Method == "" && len(m.ID) > 0 {
		if r.replaying != "" && string(m.ID) == r.replaying {
			r.replaying = ""
			logf("reconnected; session restored")
			if r.initNote != nil {
				r.sess.in <- r.initNote
			}
			r.flush()
			return
		}
		delete(r.inflight, string(m.ID))
	}
	r.emit(line)
}

func (r *relay) flush() {
	p := r.pending
	r.pending = nil
	r.downSince = time.Time{}
	for _, l := range p {
		r.send(l)
	}
}

func (r *relay) start() {
	r.attempts++
	c := exec.Command(r.argv[0], r.argv[1:]...)
	hideWindow(c)
	c.Stderr = os.Stderr
	w, err1 := c.StdinPipe()
	o, err2 := c.StdoutPipe()
	if err1 != nil || err2 != nil {
		logf("pipe: %v %v", err1, err2)
		r.scheduleRetry()
		return
	}
	if err := c.Start(); err != nil {
		logf("start %s: %v", r.argv[0], err)
		r.scheduleRetry()
		return
	}
	s := &session{cmd: c, in: make(chan []byte, 4096), out: make(chan []byte, 256)}
	go readLines(o, s.out)
	go func() {
		for l := range s.in {
			if _, err := w.Write(l); err != nil {
				break
			}
		}
		w.Close()
		for range s.in { // drain so senders never block on a dead session
		}
	}()
	r.sess = s
	r.started = time.Now()
	if r.initReq == nil {
		r.flush()
		return
	}
	// Replay the client's initialize under the relay's own id.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(r.initReq, &obj); err != nil {
		logf("saved initialize unreadable: %v", err)
		r.flush()
		return
	}
	id := fmt.Sprintf("%q", fmt.Sprintf("%s%d", relayInitPrefix, r.attempts))
	obj["id"] = json.RawMessage(id)
	b, _ := json.Marshal(obj)
	r.replaying = id
	r.replayDue = time.Now().Add(r.replayTimeout)
	s.in <- append(b, '\n')
}

func (r *relay) scheduleRetry() {
	if r.backoff == 0 {
		r.backoff = time.Second
	} else if r.backoff < 30*time.Second {
		r.backoff *= 2
		if r.backoff > 30*time.Second {
			r.backoff = 30 * time.Second
		}
	}
	r.nextTry = time.Now().Add(r.backoff)
	if r.downSince.IsZero() {
		r.downSince = time.Now()
	}
}

func (r *relay) dropped(why string) {
	s := r.sess
	r.sess = nil
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	close(s.in)
	go s.cmd.Wait()
	for k, id := range r.inflight {
		r.errorReply(id, -32001, "mcp-relay: the connection to the MCP server dropped before the reply came, so the call's outcome is unknown. Check whether it happened before retrying anything that writes.")
		delete(r.inflight, k)
	}
	r.replaying = ""
	if time.Since(r.started) > time.Minute {
		r.backoff = 0
	}
	logf("server connection ended (%s); reconnecting", why)
	r.scheduleRetry()
}

func (r *relay) failQueued() {
	keep := r.pending[:0]
	for _, l := range r.pending {
		var m msg
		if json.Unmarshal(l, &m) == nil && m.Method != "" && len(m.ID) > 0 {
			r.errorReply(m.ID, -32002, "mcp-relay: not connected to the MCP server (still retrying). Nothing was sent.")
			continue
		}
		if m.Method == "initialize" || m.Method == "notifications/initialized" {
			keep = append(keep, l)
		}
	}
	r.pending = keep
}

func main() {
	giveup := flag.Duration("giveup", 120*time.Second, "answer queued requests with an error after this long disconnected")
	replay := flag.Duration("replay-timeout", 30*time.Second, "how long a reconnect waits for the replayed initialize")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-relay [-giveup 120s] [-replay-timeout 30s] -- <command> [args...]")
		os.Exit(2)
	}
	r := &relay{argv: flag.Args(), giveup: *giveup, replayTimeout: *replay, stdout: os.Stdout, inflight: map[string]json.RawMessage{}}
	client := make(chan []byte, 256)
	go readLines(os.Stdin, client)
	r.start()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		var serverOut chan []byte
		if r.sess != nil {
			serverOut = r.sess.out
		}
		select {
		case l, ok := <-client:
			if !ok {
				if r.sess != nil && r.sess.cmd.Process != nil {
					close(r.sess.in)
					time.Sleep(200 * time.Millisecond)
					_ = r.sess.cmd.Process.Kill()
				}
				return
			}
			r.fromClient(l)
		case l, ok := <-serverOut:
			if !ok {
				r.dropped("server output closed")
				continue
			}
			r.fromServer(l)
		case <-tick.C:
			now := time.Now()
			if r.sess != nil && r.replaying != "" && now.After(r.replayDue) {
				r.dropped("no reply to the replayed initialize")
			}
			if r.sess == nil && !r.nextTry.IsZero() && now.After(r.nextTry) {
				r.nextTry = time.Time{}
				r.start()
			}
			if !r.downSince.IsZero() && now.Sub(r.downSince) > r.giveup && len(r.pending) > 0 {
				r.failQueued()
			}
		}
	}
}
