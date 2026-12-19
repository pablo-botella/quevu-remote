package qremote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The WebSocket a stream travels in (RFC 6455), and no more of it than a
// stream needs: binary messages, pings, and the close. It is what goes
// through the proxies and the web servers that may be in front.

const (
	wsGUID      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	subprotocol = "quevu-remote"

	opContinue = 0x0
	opText     = 0x1
	opBinary   = 0x2
	opClose    = 0x8
	opPing     = 0x9
	opPong     = 0xA

	// idleTime is how long nothing may arrive, not even the answer to a
	// ping, before the other end is taken for gone.
	idleTime = 3 * pingEvery
	// pingEvery is how often each end says it is there.
	pingEvery = 20 * time.Second
)

// errWSClosed says the other end closed the WebSocket.
var errWSClosed = errors.New("qremote: the other end closed")

func wsError(what string) error { return errors.New("qremote: not a WebSocket as expected: " + what) }

type wsConn struct {
	conn   net.Conn
	br     *bufio.Reader
	idle   *idleReader
	client bool // this end called: it masks what it sends

	wmu  sync.Mutex
	wbuf []byte
	mask *rand.ChaCha8

	// answer, if it is set, is given what has to be answered, the pong of
	// a ping and the close of a close, for somebody else to send it: only
	// whoever reads calls it, and it must not wait.
	answer func(op byte, payload []byte)
}

func newWS(conn net.Conn, pending []byte, client bool) *wsConn {
	var seed [32]byte
	copy(seed[:], random(len(seed)))
	idle := &idleReader{conn: conn}
	var r io.Reader = idle
	if len(pending) > 0 {
		r = io.MultiReader(bytes.NewReader(pending), r)
	}
	return &wsConn{conn: conn, br: bufio.NewReaderSize(r, 64<<10), idle: idle, client: client, mask: rand.NewChaCha8(seed)}
}

// idleReader reads from a connection that, once the stream is open, must
// not be silent for longer than limit. Until then limit is zero, and the
// time is of whoever opens it. Only the one that reads changes it.
type idleReader struct {
	conn  net.Conn
	limit time.Duration
}

func (r *idleReader) Read(p []byte) (int, error) {
	if r.limit > 0 {
		r.conn.SetReadDeadline(time.Now().Add(r.limit))
	}
	return r.conn.Read(p)
}

// maskBytes applies the mask of a frame, which is its own inverse.
func maskBytes(key [4]byte, b []byte) {
	k := uint64(binary.LittleEndian.Uint32(key[:]))
	k |= k << 32
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)^k)
		b = b[8:]
	}
	for i := range b {
		b[i] ^= key[i&3]
	}
}

// cut closes the connection at once, without the goodbye of TLS, which
// would wait for a road that may be full.
func (w *wsConn) cut() {
	if t, ok := w.conn.(*tls.Conn); ok {
		t.NetConn().Close()
	}
	w.conn.Close()
}

// writeFrame sends one whole message, or a ping, a pong or the close.
func (w *wsConn) writeFrame(op byte, p []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	b := append(w.wbuf[:0], 0x80|op)
	var masked byte
	if w.client {
		masked = 0x80
	}
	switch n := len(p); {
	case n < 126:
		b = append(b, masked|byte(n))
	case n <= 0xFFFF:
		b = append(b, masked|126, byte(n>>8), byte(n))
	default:
		b = append(b, masked|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if w.client {
		var key [4]byte
		binary.LittleEndian.PutUint32(key[:], uint32(w.mask.Uint64()))
		b = append(b, key[:]...)
		at := len(b)
		b = append(b, p...)
		maskBytes(key, b[at:])
	} else {
		b = append(b, p...)
	}
	w.wbuf = b[:0]
	_, err := w.conn.Write(b)
	return err
}

// readMessage waits for the next binary message, answering the pings on
// the way. It returns errWSClosed if the other end closes.
func (w *wsConn) readMessage(max int) ([]byte, error) {
	var msg []byte
	started := false
	for {
		var h [8]byte
		if _, err := io.ReadFull(w.br, h[:2]); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0F
		if h[0]&0x70 != 0 {
			return nil, wsError("an extension nobody asked for")
		}
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7F)
		switch n {
		case 126:
			if _, err := io.ReadFull(w.br, h[:2]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(h[:]))
		case 127:
			if _, err := io.ReadFull(w.br, h[:8]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(h[:])
		}
		// Whoever calls masks, and whoever accepts does not.
		if masked == w.client {
			return nil, wsError("the mask")
		}
		var key [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, key[:]); err != nil {
				return nil, err
			}
		}
		if op >= 0x8 {
			if !fin || n > 125 {
				return nil, wsError("a control frame")
			}
			ctl := make([]byte, n)
			if _, err := io.ReadFull(w.br, ctl); err != nil {
				return nil, err
			}
			if masked {
				maskBytes(key, ctl)
			}
			switch op {
			case opPing:
				if w.answer != nil {
					w.answer(opPong, ctl)
				} else if err := w.writeFrame(opPong, ctl); err != nil {
					return nil, err
				}
			case opPong:
			case opClose:
				if ctl = ctl[:min(len(ctl), 2)]; w.answer != nil {
					w.answer(opClose, ctl)
				} else {
					w.writeFrame(opClose, ctl)
				}
				return nil, errWSClosed
			default:
				return nil, wsError("an unknown frame")
			}
			continue
		}
		switch {
		case op == opBinary && !started:
			started = true
		case op == opContinue && started:
		default:
			return nil, wsError("a frame out of place")
		}
		if n > uint64(max-len(msg)) {
			return nil, wsError("a message too large")
		}
		at := len(msg)
		msg = slices.Grow(msg, int(n))[:at+int(n)]
		if _, err := io.ReadFull(w.br, msg[at:]); err != nil {
			return nil, err
		}
		if masked {
			maskBytes(key, msg[at:])
		}
		if fin {
			return msg, nil
		}
	}
}

func wsAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// headerHas says whether a header that is a list has a word in it.
func headerHas(h http.Header, name, word string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), word) {
				return true
			}
		}
	}
	return false
}

// wsAccept takes over the connection of a request that asks for a
// stream. If it cannot, it has answered the request and says why.
func wsAccept(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || !headerHas(r.Header, "Connection", "upgrade") ||
		!headerHas(r.Header, "Upgrade", "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		key == "" || !headerHas(r.Header, "Sec-WebSocket-Protocol", subprotocol) {
		w.Header().Set("X-Quevu-Remote", "1")
		http.Error(w, "this address takes streams of quevu-remote only", http.StatusBadRequest)
		return nil, errors.New("not a stream of quevu-remote")
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		w.Header().Set("X-Quevu-Remote", "1")
		http.Error(w, "a stream needs HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return nil, errors.New("the web server does not let go of the connection (HTTP/2?)")
	}
	// What the web server said about time is over: a stream has its own.
	conn.SetDeadline(time.Time{})
	var pending []byte
	if n := brw.Reader.Buffered(); n > 0 {
		pending, _ = brw.Reader.Peek(n)
		pending = slices.Clone(pending)
	}
	answer := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\nSec-WebSocket-Protocol: " + subprotocol + "\r\n\r\n"
	if _, err := conn.Write([]byte(answer)); err != nil {
		conn.Close()
		return nil, err
	}
	return newWS(conn, pending, false), nil
}

// wsDial calls an address and asks for a stream.
func wsDial(ctx context.Context, u *url.URL, secure bool, cfg *tls.Config) (*wsConn, error) {
	addr := u.Host
	if u.Port() == "" {
		port := "80"
		if secure {
			port = "443"
		}
		addr = net.JoinHostPort(u.Hostname(), port)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// If the context ends, whatever is waiting on the connection wakes.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	fail := func(err error) (*wsConn, error) {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if secure {
		c := &tls.Config{}
		if cfg != nil {
			c = cfg.Clone()
		}
		if c.ServerName == "" {
			c.ServerName = u.Hostname()
		}
		// A stream is HTTP/1.1 that changes into something else.
		c.NextProtos = []string{"http/1.1"}
		tc := tls.Client(conn, c)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		conn = tc
	}
	key := base64.StdEncoding.EncodeToString(random(16))
	path := u.RequestURI()
	ask := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: " + subprotocol + "\r\n\r\n"
	if _, err := conn.Write([]byte(ask)); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		reason := words(said)
		if reason == "" || resp.Header.Get("X-Quevu-Remote") == "" {
			reason = "the other end answered " + resp.Status + ", not as quevu-remote does"
		}
		return fail(&Refused{Reason: reason})
	}
	if !headerHas(resp.Header, "Upgrade", "websocket") || !headerHas(resp.Header, "Connection", "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != wsAcceptKey(key) {
		return fail(wsError("the answer to the request"))
	}
	if !stop() {
		return fail(ctx.Err())
	}
	conn.SetDeadline(time.Time{})
	var pending []byte
	if n := br.Buffered(); n > 0 {
		pending, _ = br.Peek(n)
		pending = slices.Clone(pending)
	}
	return newWS(conn, pending, true), nil
}

// streamURL reads the address of a stream. https and wss are the same,
// and so are http and ws.
func streamURL(raw string) (u *url.URL, secure bool, err error) {
	u, err = url.Parse(raw)
	if err != nil {
		return nil, false, err
	}
	switch u.Scheme {
	case "https", "wss":
		secure = true
	case "http", "ws":
	default:
		return nil, false, fmt.Errorf("qremote: a stream goes to an address of https, not of %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, false, fmt.Errorf("qremote: %q has no machine to call", raw)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, secure, nil
}
