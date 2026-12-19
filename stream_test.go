package qremote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// accepted is the next stream of a listener, which must come soon.
func accepted(t *testing.T, l *Listener) net.Conn {
	t.Helper()
	type got struct {
		conn net.Conn
		err  error
	}
	ch := make(chan got, 1)
	go func() {
		conn, err := l.Accept()
		ch <- got{conn, err}
	}()
	select {
	case g := <-ch:
		if g.err != nil {
			t.Fatal(g.err)
		}
		return g.conn
	case <-time.After(10 * time.Second):
		t.Fatal("no stream was accepted")
		return nil
	}
}

func TestAStreamBetweenTwoEnds(t *testing.T) {
	p := newPair(t)
	l := p.acceptor.Listen(View)
	mux := http.NewServeMux()
	mux.Handle("/panel", l)
	srv := tlsServer(mux)
	defer srv.Close()
	c := p.caller(t, "view,operate", srv)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	here, err := c.Dial(ctx, srv.URL+"/panel")
	if err != nil {
		t.Fatal(err)
	}
	there := accepted(t, l)
	if who, ok := PeerOfConn(there); !ok || who.Name != "the-view-operate" || !who.May(Operate) || who.Addr == "" {
		t.Fatalf("the acceptor sees the caller as %+v, %v", who, ok)
	}
	if _, ok := PeerOfConn(here); ok {
		t.Fatal("the caller has a peer with a token")
	}
	if here.RemoteAddr().String() != there.LocalAddr().String() {
		t.Fatalf("the addresses: %v and %v", here.RemoteAddr(), there.LocalAddr())
	}

	// A few words each way.
	say := func(from, to net.Conn, text string) {
		t.Helper()
		if _, err := io.WriteString(from, text); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(text))
		if _, err := io.ReadFull(to, got); err != nil || string(got) != text {
			t.Fatalf("arrived %q, %v; want %q", got, err, text)
		}
	}
	say(here, there, "hello from the caller")
	say(there, here, "hello from the acceptor")

	// A ping of each end in between does not get in the way.
	if err := here.(*Conn).ws.writeFrame(opPing, []byte("there?")); err != nil {
		t.Fatal(err)
	}
	if err := there.(*Conn).ws.writeFrame(opPing, nil); err != nil {
		t.Fatal(err)
	}
	say(here, there, "after the pings")
	say(there, here, "after the pings")

	// Much more than a message carries, both ways at once, read in pieces
	// of any size.
	var wg sync.WaitGroup
	for _, dir := range [][2]net.Conn{{here, there}, {there, here}} {
		data := make([]byte, 3<<20+12345)
		rand.Read(data)
		want := sha256.Sum256(data)
		wg.Add(2)
		go func() {
			defer wg.Done()
			for at := 0; at < len(data); {
				n := min(len(data)-at, 1+at%100_000)
				if _, err := dir[0].Write(data[at : at+n]); err != nil {
					t.Error(err)
					return
				}
				at += n
			}
		}()
		go func() {
			defer wg.Done()
			h := sha256.New()
			if _, err := io.CopyBuffer(h, io.LimitReader(dir[1], int64(len(data))), make([]byte, 7777)); err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(h.Sum(nil), want[:]) {
				t.Error("what arrived is not what was sent")
			}
		}()
	}
	wg.Wait()

	// A Read gives up at its moment, and the stream goes on.
	here.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := here.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a Read past its moment: %v", err)
	}
	here.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := here.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a Read whose moment is past: %v", err)
	}
	here.SetReadDeadline(time.Time{})
	say(there, here, "after the deadline")

	// The end, said by the caller: the acceptor reads what was left and
	// then the end.
	if _, err := io.WriteString(here, "the last words"); err != nil {
		t.Fatal(err)
	}
	if err := here.Close(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(there)
	if err != nil || string(rest) != "the last words" {
		t.Fatalf("at the end arrived %q, %v", rest, err)
	}
	if _, err := here.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a Read after Close: %v", err)
	}
	if _, err := here.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a Write after Close: %v", err)
	}
	if err := there.Close(); err != nil {
		t.Fatal(err)
	}
	if err := here.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
}

func TestAStreamThatIsCut(t *testing.T) {
	p := newPair(t)
	l := p.acceptor.Listen("")
	srv := tlsServer(l)
	defer srv.Close()
	c := p.caller(t, "view", srv)
	here, err := c.Dial(context.Background(), strings.Replace(srv.URL, "https://", "wss://", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	there := accepted(t, l)
	if _, err := io.WriteString(there, "half a"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(here, got); err != nil || string(got) != "half a" {
		t.Fatalf("arrived %q, %v", got, err)
	}
	// The wire goes, with no goodbye from the other end.
	there.(*Conn).ws.conn.Close()
	if rest, err := io.ReadAll(here); err == nil || len(rest) != 0 {
		t.Fatalf("a stream that was cut ended as one that was closed: %q, %v", rest, err)
	}

	// A goodbye of the WebSocket is not the end either: only what comes
	// sealed is of the other end.
	here2, err := c.Dial(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer here2.Close()
	there2 := accepted(t, l)
	there2.(*Conn).ws.writeFrame(opClose, []byte{0x03, 0xE8})
	if _, err := io.ReadAll(here2); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a close that was not sealed: %v", err)
	}
	there2.Close()

	// What is not sealed with the key of the stream ends it.
	here3, err := c.Dial(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer here3.Close()
	there3 := accepted(t, l)
	there3.(*Conn).ws.writeFrame(opBinary, bytes.Repeat([]byte{'D'}, 64))
	if _, err := io.ReadAll(here3); !errors.Is(err, errSeal) {
		t.Fatalf("a message that was not sealed: %v", err)
	}
	there3.Close()
}

func TestAStreamThatIsNotAccepted(t *testing.T) {
	p := newPair(t)
	p.acceptor.Prefix = "/inside"
	l := p.acceptor.Listen(Operate)
	mux := http.NewServeMux()
	mux.Handle("/inside/panel", http.StripPrefix("/inside", l))
	mux.Handle("/panel", l) // as if somebody in front had sent it here
	srv := tlsServer(mux)
	defer srv.Close()
	url := srv.URL + "/inside/panel"
	ctx := context.Background()

	good := p.caller(t, "view,operate", srv)
	conn, err := good.Dial(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	accepted(t, l).Close()

	t.Run("a token that may not", func(t *testing.T) {
		_, err := p.caller(t, "view", srv).Dial(ctx, url)
		refusedWith(t, err, true, `not for "operate"`)
		if r := p.lastRefusal(t); r.Name != "the-view" || r.Path != "/panel" {
			t.Errorf("the acceptor was told %+v", r)
		}
	})
	t.Run("a token nobody gave", func(t *testing.T) {
		c := p.caller(t, "view", srv)
		c.Token = "made-up"
		_, err := c.Dial(ctx, url)
		refusedWith(t, err, true, "not accepted")
		p.lastRefusal(t)
	})
	t.Run("a key nobody has", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		k, _ := NewKey(9, time.Now().Add(time.Hour))
		c.Keys.Set(k)
		_, err := c.Dial(ctx, url)
		refusedWith(t, err, false, "no key 9")
		p.lastRefusal(t)
	})
	t.Run("the number of a key and another secret", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		k, _ := NewKey(1, time.Now().Add(time.Hour))
		c.Keys.Set(k)
		_, err := c.Dial(ctx, url)
		if err == nil {
			t.Fatal("it was accepted")
		}
		if r := p.lastRefusal(t); !strings.Contains(r.Reason, "not sealed with key 1") {
			t.Errorf("the acceptor was told %+v", r)
		}
	})
	t.Run("a stream opened to another address", func(t *testing.T) {
		_, err := good.Dial(ctx, srv.URL+"/panel")
		refusedWith(t, err, true, "was opened to /panel and has arrived at /inside/panel")
		p.lastRefusal(t)
	})
	t.Run("an address that is not https", func(t *testing.T) {
		if _, err := good.Dial(ctx, strings.Replace(url, "https://", "ws://", 1)); !errors.Is(err, errPlain) {
			t.Fatalf("%v, want the error of an address that is not https", err)
		}
	})
	t.Run("a request that asks for no stream", func(t *testing.T) {
		resp, err := srv.Client().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("answered %s", resp.Status)
		}
		p.lastRefusal(t)
	})
	t.Run("a certificate nobody vouches for", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		c.TLS = nil
		if _, err := c.Dial(ctx, url); err == nil {
			t.Fatal("it was accepted")
		}
	})
	t.Run("several addresses, the first of nobody", func(t *testing.T) {
		dead, _ := newLocalListener()
		addr := dead.Addr().String()
		dead.Close()
		conn, err := good.Dial(ctx, "https://"+addr+"/inside/panel", url)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		accepted(t, l).Close()
		if _, err := good.Dial(ctx, "https://"+addr+"/inside/panel"); err == nil {
			t.Fatal("nobody answered, and it was accepted")
		}
	})
	t.Run("an end that never answers", func(t *testing.T) {
		silent, _ := newLocalListener()
		defer silent.Close()
		go func() {
			for {
				conn, err := silent.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
			}
		}()
		c := p.caller(t, "view,operate", nil)
		c.Plain = true
		ctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := c.Dial(ctx, "http://"+silent.Addr().String()+"/panel")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%v, want the end of the context", err)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("it gave up after %s", took)
		}
	})
	t.Run("a listener that is closed", func(t *testing.T) {
		l.Close()
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close: %v", err)
		}
		_, err := good.Dial(ctx, url)
		refusedWith(t, err, false, "any more")
	})
}

func TestAStreamWithoutHTTPSWhenItIsAsked(t *testing.T) {
	p := newPair(t)
	l := p.acceptor.Listen(View)
	srv := plainServer(l)
	defer srv.Close()
	c := p.caller(t, "view", nil)
	c.Plain = true
	here, err := c.Dial(context.Background(), srv.URL+"/any/path?and=query")
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	there := accepted(t, l)
	defer there.Close()
	io.WriteString(here, "sealed on a plain road")
	got := make([]byte, 22)
	if _, err := io.ReadFull(there, got); err != nil || string(got) != "sealed on a plain road" {
		t.Fatalf("arrived %q, %v", got, err)
	}
}

// A WebSocket may arrive in pieces, with a ping in the middle: whatever
// is in front is free to cut a message as it likes.
func TestAMessageInPieces(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	caller, acceptor := newWS(a, nil, true), newWS(b, nil, false)

	frame := func(first byte, payload string) []byte {
		key := [4]byte{1, 2, 3, 4}
		out := []byte{first, 0x80 | byte(len(payload))}
		out = append(out, key[:]...)
		body := []byte(payload)
		maskBytes(key, body)
		return append(out, body...)
	}
	go func() {
		a.Write(frame(opBinary, "a message "))                         // not the last piece
		a.Write(frame(0x80|opPing, "still there?"))                    // in the middle
		a.Write(frame(opContinue, "in three "))                        // not the last either
		a.Write(frame(0x80|opContinue, "pieces"))                      // the last
		caller.writeFrame(opBinary, bytes.Repeat([]byte("x"), 70_000)) // one that needs the long length
	}()
	pong := make(chan []byte, 1)
	go func() {
		// The answer to the ping, as the caller would read it.
		h := make([]byte, 2+len("still there?"))
		io.ReadFull(a, h)
		pong <- h
	}()
	msg, err := acceptor.readMessage(1 << 20)
	if err != nil || string(msg) != "a message in three pieces" {
		t.Fatalf("read %q, %v", msg, err)
	}
	if h := <-pong; h[0] != 0x80|opPong || string(h[2:]) != "still there?" {
		t.Fatalf("the ping was answered with % x", h)
	}
	msg, err = acceptor.readMessage(1 << 20)
	if err != nil || len(msg) != 70_000 || msg[69_999] != 'x' {
		t.Fatalf("read %d bytes, %v", len(msg), err)
	}

	// What does not fit, or is not what a stream sends, ends it.
	go caller.writeFrame(opBinary, make([]byte, 2000))
	if _, err := acceptor.readMessage(1000); err == nil {
		t.Fatal("a message too large was read")
	}
	a2, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	acceptor2 := newWS(b2, nil, false)
	go a2.Write(frame(0x80|opText, "text"))
	if _, err := acceptor2.readMessage(1000); err == nil {
		t.Fatal("a message of text was read")
	}
	a3, b3 := net.Pipe()
	defer a3.Close()
	defer b3.Close()
	acceptor3 := newWS(b3, nil, false)
	go a3.Write([]byte{0x80 | opBinary, 2, 'n', 'o'}) // a caller that does not mask
	if _, err := acceptor3.readMessage(1000); err == nil {
		t.Fatal("a message with no mask was read from a caller")
	}
}

func TestTheMaskIsItsOwnInverse(t *testing.T) {
	for n := range 40 {
		data := make([]byte, n)
		rand.Read(data)
		want := append([]byte(nil), data...)
		key := [4]byte{0xA1, 0x02, 0xF3, 0x44}
		maskBytes(key, data)
		for i := range data {
			if data[i] != want[i]^key[i%4] {
				t.Fatalf("%d bytes: byte %d is wrong", n, i)
			}
		}
		maskBytes(key, data)
		if !bytes.Equal(data, want) {
			t.Fatalf("%d bytes: twice is not the same", n)
		}
	}
}
