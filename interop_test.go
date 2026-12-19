package qremote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The WebSocket here is written for this package alone, so it is tried
// against others: the client of Node, if there is a Node at hand, and
// any server that echoes, if QREMOTE_WS_ECHO says where one is.

const nodeClient = `
const ws = new WebSocket(process.argv[1], 'quevu-remote');
ws.binaryType = 'arraybuffer';
const sizes = [5, 70000, 300, 0, 126, 65536];
let at = 0;
const send = () => ws.send(new Uint8Array(sizes[at]).fill(at + 1));
ws.onopen = send;
ws.onmessage = (ev) => {
  const got = new Uint8Array(ev.data);
  if (got.length !== sizes[at] || got.some((b) => b !== at + 1)) { console.log('bad echo of message ' + at); process.exit(1); }
  if (++at < sizes.length) return send();
  ws.close(1000);
};
ws.onclose = (ev) => { console.log(at === sizes.length && ev.wasClean ? 'ok ' + ws.protocol : 'closed early'); };
ws.onerror = () => { console.log('error'); };
`

func TestAgainstTheWebSocketOfNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("there is no node here")
	}
	if out, err := exec.Command(node, "-e", "process.exit(typeof WebSocket === 'function' ? 0 : 1)").CombinedOutput(); err != nil {
		t.Skipf("this node has no WebSocket: %s", out)
	}
	ended := make(chan error, 1)
	srv := plainServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := wsAccept(w, r)
		if err != nil {
			ended <- err
			return
		}
		defer ws.conn.Close()
		for {
			msg, err := ws.readMessage(1 << 20)
			if err != nil {
				ended <- err
				return
			}
			if err := ws.writeFrame(opBinary, msg); err != nil {
				ended <- err
				return
			}
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, "-e", nodeClient, strings.Replace(srv.URL, "http://", "ws://", 1)+"/x").CombinedOutput()
	if got := strings.TrimSpace(string(out)); err != nil || got != "ok quevu-remote" {
		t.Fatalf("node said %q, %v", got, err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, errWSClosed) {
			t.Fatalf("the server ended with %v, want the close of the other end", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not see the close")
	}
}

func TestAgainstAnEchoServer(t *testing.T) {
	where := os.Getenv("QREMOTE_WS_ECHO")
	if where == "" {
		t.Skip("QREMOTE_WS_ECHO does not say where a server that echoes is")
	}
	u, secure, err := streamURL(where)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ws, err := wsDial(ctx, u, secure, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.conn.Close()
	ws.conn.SetDeadline(time.Now().Add(20 * time.Second))
	for i, size := range []int{5, 70000, 300, 0, 126, 65536} {
		msg := bytes.Repeat([]byte{byte(i + 1)}, size)
		if err := ws.writeFrame(opBinary, msg); err != nil {
			t.Fatal(err)
		}
		if err := ws.writeFrame(opPing, []byte("there?")); err != nil {
			t.Fatal(err)
		}
		got, err := ws.readMessage(1 << 20)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("message %d of %d bytes: echoed %d bytes, %v", i, size, len(got), err)
		}
	}
	if err := ws.writeFrame(opClose, []byte{0x03, 0xE8}); err != nil {
		t.Fatal(err)
	}
	// A server answers the close, or just goes: both are an end.
	if _, err := ws.readMessage(1 << 20); !errors.Is(err, errWSClosed) && !errors.Is(err, io.EOF) {
		t.Fatalf("after the close: %v", err)
	}
}
