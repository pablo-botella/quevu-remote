package qremote

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	// maxChunk is the most one message of a stream carries.
	maxChunk = 32 << 10
	// maxMessage is the most a sealed message weighs.
	maxMessage = 1 + maxChunk + tagSize
	// helloTime is how long the two ends have to agree.
	helloTime = 15 * time.Second
	// closeTime is how long a stream that is closed waits to say so.
	closeTime = 2 * time.Second
)

var errSeal = errors.New("qremote: what arrived was not sealed by the other end")

// Conn is a stream between two machines, sealed: what is written at one
// end is read at the other, in order, and nobody in between can read it,
// change it, or cut it without it being noticed. It is a net.Conn.
//
// When the other end closes, Read gives io.EOF. If the stream is cut by
// anything else it gives another error: io.ErrUnexpectedEOF, or what the
// network said.
//
// Read and Write have their deadlines, and one that runs out leaves the
// stream as it was: what Write said it had written will arrive, and the
// rest can be written again.
type Conn struct {
	ws   *wsConn
	peer Peer // who called, at the end that accepted
	from bool // peer is set

	// Once the stream runs only writer sends, and Write hands it the
	// pieces: whoever reads never waits for whoever writes.
	send   cipher.AEAD
	sseq   uint64
	sbuf   []byte
	smu    sync.Mutex    // one Write at a time
	out    chan []byte   // a piece for writer to seal and send
	sealed chan struct{} // writer has sealed it and no longer needs it
	pongs  chan []byte   // the answer to a ping of the other end
	echo   chan []byte   // the answer to its close
	bye    chan struct{} // closed by Close: say goodbye and end
	wrote  chan struct{} // closed when writer has ended
	wfail  chan struct{} // closed if nothing more can be sent: serr says why
	serr   error
	said   bool // the goodbye went out
	wdead  deadline

	recv  cipher.AEAD
	rseq  uint64
	in    chan []byte // what has arrived, opened
	rerr  error       // why nothing more will arrive: set before in is closed
	rmu   sync.Mutex  // one Read at a time
	rest  []byte      // what is left of the last message
	rdead deadline

	done   chan struct{} // closed by Close
	pumped chan struct{} // closed when nothing more is read
	once   sync.Once
}

func newConn(ws *wsConn, send, recv cipher.AEAD) *Conn {
	return &Conn{
		ws: ws, send: send, recv: recv,
		out: make(chan []byte), sealed: make(chan struct{}, 1),
		pongs: make(chan []byte, 1), echo: make(chan []byte, 1),
		bye: make(chan struct{}), wrote: make(chan struct{}), wfail: make(chan struct{}),
		wdead: makeDeadline(),
		in:    make(chan []byte, 4), rdead: makeDeadline(),
		done: make(chan struct{}), pumped: make(chan struct{}),
	}
}

// start lets the stream run, once the two ends have agreed.
func (c *Conn) start() {
	c.ws.conn.SetDeadline(time.Time{})
	c.ws.idle.limit = idleTime
	c.ws.answer = c.answer
	go c.pump()
	go c.writer()
}

// seal makes the next message of this end. What it returns is good until
// the next one is made.
func (c *Conn) seal(kind byte, data []byte) []byte {
	b := append(c.sbuf[:0], kind)
	b = append(b, data...)
	b = c.send.Seal(b[:0], streamNonce(c.sseq), b, nil)
	c.sseq++
	c.sbuf = b[:0]
	return b
}

// sendMessage seals one message and sends it. It is for whoever sends at
// the moment: the one that opens the stream, and then writer.
func (c *Conn) sendMessage(kind byte, data []byte) error {
	return c.ws.writeFrame(opBinary, c.seal(kind, data))
}

// readOne waits for one message and opens it.
func (c *Conn) readOne(max int) ([]byte, error) {
	msg, err := c.ws.readMessage(max)
	if err != nil {
		return nil, err
	}
	plain, err := c.recv.Open(msg[:0], streamNonce(c.rseq), msg, nil)
	if err != nil {
		return nil, errSeal
	}
	c.rseq++
	if len(plain) == 0 {
		return nil, errSeal
	}
	return plain, nil
}

// pump brings what arrives to whoever reads, until the stream ends. Once
// this end is closed it goes on reading, for nobody: the goodbye of the
// other end is in what arrives.
func (c *Conn) pump() {
	defer close(c.pumped)
	err := c.receive()
	if err != io.EOF {
		select {
		case <-c.wfail:
			// It was writer that could not go on, and closed: say why.
			if c.serr != errWSClosed {
				err = c.serr
			}
		default:
		}
	}
	c.rerr = err
	close(c.in)
	if err != io.EOF {
		select {
		case <-c.done: // Close is at it
		default:
			// Nothing more can be done with it.
			c.ws.cut()
		}
	}
}

func (c *Conn) receive() error {
	for {
		plain, err := c.readOne(maxMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, errWSClosed) {
				// Cut without the end that only the other side can say.
				return io.ErrUnexpectedEOF
			}
			return err
		}
		switch plain[0] {
		case frameData:
			if len(plain) == 1 {
				continue
			}
			select {
			case <-c.done:
				continue // closed here: it is for nobody
			default:
			}
			select {
			case c.in <- plain[1:]:
			case <-c.done:
			}
		case frameEnd:
			// The goodbye of the WebSocket comes right behind, and the
			// answer to it tells the other end that all it sent arrived.
			c.ws.idle.limit = closeTime
			c.ws.readMessage(maxMessage)
			return io.EOF
		default:
			return errSeal
		}
	}
}

// answer leaves for writer what the WebSocket owes the other end: the
// answer to a ping, or to its close. Whoever reads must not send: with
// the road full both ways, each end would wait for the other to read.
func (c *Conn) answer(op byte, p []byte) {
	ch := c.pongs
	if op == opClose {
		ch = c.echo
	}
	for {
		select {
		case ch <- p:
			return
		default:
		}
		// One was still waiting: the last is the one that counts.
		select {
		case <-ch:
		default:
		}
	}
}

// writer is the only one that sends once the stream runs: the pieces that
// Write hands it, a ping now and then so that nothing on the way closes a
// stream for being quiet, what the WebSocket owes, and the goodbye.
func (c *Conn) writer() {
	defer close(c.wrote)
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		var err error
		select {
		case p := <-c.out:
			b := c.seal(frameData, p)
			c.sealed <- struct{}{}
			err = c.ws.writeFrame(opBinary, b)
		case p := <-c.pongs:
			err = c.ws.writeFrame(opPong, p)
		case <-t.C:
			err = c.ws.writeFrame(opPing, nil)
		case p := <-c.echo:
			// The other end has closed: after the answer nothing is sent.
			c.ws.writeFrame(opClose, p)
			err = errWSClosed
		case <-c.bye:
			c.said = c.sendMessage(frameEnd, nil) == nil &&
				c.ws.writeFrame(opClose, []byte{0x03, 0xE8}) == nil
			return
		}
		if err != nil {
			c.serr = err
			close(c.wfail)
			if err != errWSClosed {
				select {
				case <-c.done: // Close is at it
				default:
					// A message cut half way: nothing more can be done with it.
					c.ws.cut()
				}
			}
			return
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.rest) == 0 {
		if len(p) == 0 {
			return 0, nil
		}
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-c.rdead.wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
		select {
		case b, ok := <-c.in:
			if !ok {
				return 0, c.rerr
			}
			c.rest = b
		case <-c.done:
			return 0, net.ErrClosed
		case <-c.rdead.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// Write hands what it is given to writer, in pieces, and returns when the
// last one is taken: like any connection, that it was written does not
// say that it has arrived.
func (c *Conn) Write(p []byte) (int, error) {
	c.smu.Lock()
	defer c.smu.Unlock()
	n := 0
	for {
		// What stops a Write comes before what lets it go on.
		select {
		case <-c.done:
			return n, net.ErrClosed
		case <-c.wfail:
			return n, c.serr
		case <-c.wdead.wait():
			return n, os.ErrDeadlineExceeded
		default:
		}
		if len(p) == 0 {
			return n, nil
		}
		chunk := p[:min(len(p), maxChunk)]
		select {
		case c.out <- chunk:
			<-c.sealed // writer keeps nothing of p
			n += len(chunk)
			p = p[len(chunk):]
		case <-c.done:
			return n, net.ErrClosed
		case <-c.wfail:
			return n, c.serr
		case <-c.wdead.wait():
			return n, os.ErrDeadlineExceeded
		}
	}
}

// Close ends the stream and tells the other end, which answers when it
// has read all that was sent: Close waits for that answer, though not for
// long. It always returns nil.
func (c *Conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		// What writer has in hand has this long, and so have the goodbye
		// and its answer.
		limit := time.Now().Add(closeTime)
		c.ws.conn.SetWriteDeadline(limit)
		c.smu.Lock() // a Write that was waiting has given up
		close(c.bye)
		c.smu.Unlock()
		<-c.wrote
		heard := false
		if c.said {
			// Closing before the other end has read everything could take
			// from it what was still on the way.
			wait := time.NewTimer(time.Until(limit))
			select {
			case <-c.pumped:
				heard = true
			case <-wait.C:
			}
			wait.Stop()
		}
		if heard {
			c.ws.conn.Close()
		} else {
			c.ws.cut()
		}
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr  { return c.ws.conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.ws.conn.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	c.rdead.set(t)
	c.wdead.set(t)
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.rdead.set(t)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.wdead.set(t)
	return nil
}

// PeerOfConn says who is at the other end of a stream that a Listener
// accepted.
func PeerOfConn(conn net.Conn) (Peer, bool) {
	c, ok := conn.(*Conn)
	if !ok || !c.from {
		return Peer{}, false
	}
	return c.peer, true
}

// deadline is a moment after which a Read, or a Write, gives up.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{} // closed when the moment has come
}

func makeDeadline() deadline { return deadline{cancel: make(chan struct{})} }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired: wait for it to have closed
	}
	d.timer = nil
	closed := isClosed(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if wait := time.Until(t); wait > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(wait, func() { close(cancel) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *deadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// Dial opens a stream to an address where an Acceptor has a Listener. The
// address is of https, or of wss, which is the same. With more than one,
// they are tried in order until one answers.
//
// The context is for opening it: once open, the stream is closed with
// Close.
func (c *Caller) Dial(ctx context.Context, address string, more ...string) (net.Conn, error) {
	var first error
	for _, a := range append([]string{address}, more...) {
		conn, err := c.dial(ctx, a)
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}

func (c *Caller) dial(ctx context.Context, address string) (*Conn, error) {
	u, secure, err := streamURL(address)
	if err != nil {
		return nil, err
	}
	if !secure && !c.Plain {
		return nil, errPlain
	}
	if c.Keys == nil {
		return nil, ErrNoKey
	}
	key, err := c.Keys.current(c.clock.now())
	if err != nil {
		return nil, err
	}
	if len(c.Token)+len(u.Path) > 4000 {
		return nil, errors.New("qremote: the token or the path is too long")
	}
	ws, err := wsDial(ctx, u, secure, c.TLS)
	if err != nil {
		return nil, err
	}
	ws.conn.SetDeadline(time.Now().Add(helloTime))
	stop := context.AfterFunc(ctx, func() { ws.conn.SetDeadline(time.Unix(1, 0)) })
	conn, err := c.hello(ws, key, u.Path)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		ws.conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	conn.start()
	return conn, nil
}

// hello is the caller's part of the agreement.
func (c *Caller) hello(ws *wsConn, key Key, path string) (*Conn, error) {
	mine := random(saltSize)
	msg := append([]byte(magic), kindHello)
	msg = binary.BigEndian.AppendUint32(msg, key.ID)
	msg = append(msg, mine...)
	if err := ws.writeFrame(opBinary, msg); err != nil {
		return nil, err
	}
	reply, err := ws.readMessage(1024)
	if err != nil {
		return nil, err
	}
	if len(reply) < len(magic)+1 || string(reply[:len(magic)]) != magic {
		return nil, wsError("the other end is not quevu-remote")
	}
	switch reply[len(magic)] {
	case kindNo:
		return nil, &Refused{Reason: words(reply[len(magic)+1:])}
	case kindServer:
	default:
		return nil, wsError("the other end is not quevu-remote")
	}
	theirs := reply[len(magic)+1:]
	if len(theirs) != saltSize {
		return nil, wsError("the other end is not quevu-remote")
	}
	salt := append(mine, theirs...)
	up, err := derive(key.Secret, salt, infoUp)
	if err != nil {
		return nil, err
	}
	down, err := derive(key.Secret, salt, infoDown)
	if err != nil {
		return nil, err
	}
	conn := newConn(ws, up, down)
	first := binary.BigEndian.AppendUint16(nil, uint16(len(path)))
	first = append(first, path...)
	first = append(first, c.Token...)
	if err := conn.sendMessage(frameToken, first); err != nil {
		return nil, err
	}
	said, err := conn.readOne(1024)
	if err != nil {
		if errors.Is(err, errSeal) {
			return nil, fmt.Errorf("qremote: the other end does not have key %d as it is here", key.ID)
		}
		return nil, err
	}
	switch said[0] {
	case frameOK:
		return conn, nil
	case frameNo:
		return nil, &Refused{Reason: words(said[1:]), Proven: true}
	}
	return nil, errSeal
}

// Listener is where the streams that arrive at an address are waited for.
// It is an http.Handler, to be put at that address, and a net.Listener,
// whose Accept gives each stream once it is known who calls.
type Listener struct {
	a      *Acceptor
	need   string
	conns  chan *Conn
	closed chan struct{}
	once   sync.Once
}

// Listen makes the Listener of an address. Only a token that may do what
// need says is accepted; need may be empty, and then any token that is
// accepted will do.
//
//	l := acceptor.Listen(qremote.View)
//	mux.Handle("/panel", l)
//	conn, err := l.Accept()
func (a *Acceptor) Listen(need string) *Listener {
	return &Listener{a: a, need: need, conns: make(chan *Conn), closed: make(chan struct{})}
}

// ServeHTTP takes a request that asks for a stream. The stream is given
// to Accept; if nobody is waiting there, it waits.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case <-l.closed:
		w.Header().Set("X-Quevu-Remote", "1")
		http.Error(w, "nobody takes streams here any more", http.StatusServiceUnavailable)
		return
	default:
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		l.a.told(r, "", err.Error())
		return
	}
	ws.conn.SetDeadline(time.Now().Add(helloTime))
	conn, err := l.a.welcome(ws, r, l.need)
	if err != nil {
		ws.conn.Close()
		return
	}
	conn.start()
	select {
	case l.conns <- conn:
	case <-l.closed:
		conn.Close()
	}
}

// welcome is the acceptor's part of the agreement.
func (a *Acceptor) welcome(ws *wsConn, r *http.Request, need string) (*Conn, error) {
	name := ""
	fail := func(reason string) (*Conn, error) {
		a.told(r, name, reason)
		return nil, errors.New(reason)
	}
	hello, err := ws.readMessage(1024)
	if err != nil {
		return fail("the stream was cut before it began")
	}
	if len(hello) != len(magic)+1+4+saltSize || string(hello[:len(magic)]) != magic || hello[len(magic)] != kindHello {
		return fail("not a stream of quevu-remote")
	}
	id := binary.BigEndian.Uint32(hello[len(magic)+1:])
	theirs := hello[len(magic)+5:]
	now := a.clock.now()
	// no refuses in the clear: the caller has proved nothing yet.
	no := func(reason string) (*Conn, error) {
		ws.writeFrame(opBinary, append(append([]byte(magic), kindNo), reason...))
		return fail(reason)
	}
	if a.Keys == nil || a.Grants == nil {
		return no("nobody is accepted here")
	}
	key, err := a.Keys.find(id, now)
	if err != nil {
		return no(err.Error())
	}
	mine := random(saltSize)
	if err := ws.writeFrame(opBinary, append(append([]byte(magic), kindServer), mine...)); err != nil {
		return fail("the stream was cut before it began")
	}
	salt := append(append([]byte(nil), theirs...), mine...)
	up, err := derive(key.Secret, salt, infoUp)
	if err != nil {
		return fail("no cipher")
	}
	down, err := derive(key.Secret, salt, infoDown)
	if err != nil {
		return fail("no cipher")
	}
	conn := newConn(ws, down, up)
	first, err := conn.readOne(8192)
	if err != nil {
		if errors.Is(err, errSeal) {
			return fail(fmt.Sprintf("not sealed with key %d", id))
		}
		return fail("the stream was cut before it began")
	}
	// From here on the caller has the key, and it is answered sealed.
	refuse := func(reason string) (*Conn, error) {
		conn.sendMessage(frameNo, []byte(reason))
		return fail(reason)
	}
	if first[0] != frameToken || len(first) < 3 {
		return refuse("not a stream of quevu-remote")
	}
	n := int(binary.BigEndian.Uint16(first[1:]))
	if len(first) < 3+n {
		return refuse("not a stream of quevu-remote")
	}
	path, token := string(first[3:3+n]), first[3+n:]
	peer, err := a.Grants.admit(token, need, now)
	name = peer.Name
	if err != nil {
		return refuse(err.Error())
	}
	if here := a.Prefix + r.URL.Path; path != here {
		return refuse(fmt.Sprintf("the stream was opened to %s and has arrived at %s", path, here))
	}
	if err := conn.sendMessage(frameOK, nil); err != nil {
		return fail("the stream was cut before it began")
	}
	peer.Addr = r.RemoteAddr
	conn.peer, conn.from = peer, true
	return conn, nil
}

// Accept waits for the next stream. After Close it gives net.ErrClosed.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close stops taking streams. Those that Accept already gave go on.
func (l *Listener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr says what kind of listener this is: it has no address of its own,
// since it is wherever its handler was put.
func (l *Listener) Addr() net.Addr { return listenerAddr{} }

type listenerAddr struct{}

func (listenerAddr) Network() string { return "quevu-remote" }
func (listenerAddr) String() string  { return "quevu-remote" }
