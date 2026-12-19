package qremote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// DefaultMax is the most a call, or its answer, may weigh when nobody
// says otherwise. A call is whole in memory at both ends: what is larger
// than this goes by a stream.
const DefaultMax = 16 << 20

// DefaultWindow is how far apart the clocks of the two machines may be
// for a call to be taken, when nobody says otherwise.
const DefaultWindow = 5 * time.Minute

// Caller is the side that calls: it has the keys and one token. It must
// not be copied once it is in use.
type Caller struct {
	// Keys are the shared keys. It sends with the one in force that ends
	// first.
	Keys *Keyring
	// Token says who calls.
	Token string
	// TLS is how the certificate of the other end is checked, for a
	// stream and for the client of Client. Nil is the way of the system.
	TLS *tls.Config
	// Plain lets it call an address that is not https. What travels is
	// still sealed and nobody can change it or send it again, but anyone
	// on the way sees where the calls go, when and how much they weigh,
	// and can cut them.
	Plain bool
	// MaxAnswer is the most the answer of a call may weigh. Zero is
	// DefaultMax.
	MaxAnswer int64

	clock clock
}

// Transport is the road of an http.Client whose requests travel sealed:
// each one goes as a POST to its own address, whole inside the seal
// (method, query, headers and body), and its response comes back the
// same way. base carries them; nil is http.DefaultTransport.
//
// The address must be one where an Acceptor has a Handler. A request
// that is refused there comes back as an error, a *Refused.
func (c *Caller) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{c: c, base: base}
}

// Client is an http.Client over Transport, which checks the certificate
// of the other end as TLS says.
func (c *Caller) Client() *http.Client {
	var base http.RoundTripper
	if c.TLS != nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = c.TLS.Clone()
		base = t
	}
	return &http.Client{Transport: c.Transport(base)}
}

func (c *Caller) maxAnswer() int64 {
	if c.MaxAnswer > 0 {
		return c.MaxAnswer
	}
	return DefaultMax
}

// errPlain is what an address without https gets, unless Plain says so.
var errPlain = errors.New("qremote: the address is not https, and Plain is not set")

type transport struct {
	c    *Caller
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := t.c
	if req.Body != nil {
		defer req.Body.Close()
	}
	switch req.URL.Scheme {
	case "https":
	case "http":
		if !c.Plain {
			return nil, errPlain
		}
	default:
		return nil, fmt.Errorf("qremote: a call goes to an address of https, not of %q", req.URL.Scheme)
	}
	if c.Keys == nil {
		return nil, ErrNoKey
	}
	key, err := c.Keys.current(c.clock.now())
	if err != nil {
		return nil, err
	}

	// The request, whole, as it would be written on a wire.
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	inner := req.Clone(req.Context())
	inner.Body = io.NopCloser(bytes.NewReader(body))
	inner.ContentLength = int64(len(body))
	inner.TransferEncoding = nil
	var plain bytes.Buffer
	var pre [10]byte
	binary.BigEndian.PutUint64(pre[:], uint64(c.clock.now().UnixMilli()))
	if len(c.Token) > 0xFFFF {
		return nil, errors.New("qremote: the token is too long")
	}
	binary.BigEndian.PutUint16(pre[8:], uint16(len(c.Token)))
	plain.Write(pre[:])
	plain.WriteString(c.Token)
	if err := inner.Write(&plain); err != nil {
		return nil, err
	}

	salt := random(saltSize)
	seal, err := derive(key.Secret, salt, infoCall)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, callHead+plain.Len()+tagSize)
	out = append(out, magic...)
	out = append(out, kindCall)
	out = binary.BigEndian.AppendUint32(out, key.ID)
	out = append(out, salt...)
	out = seal.Seal(out, zeroNonce[:], plain.Bytes(), out[:callHead:callHead])

	// Outside goes the address alone: the query travels inside.
	where := *req.URL
	where.RawQuery, where.ForceQuery, where.Fragment, where.RawFragment = "", false, "", ""
	outer, err := http.NewRequestWithContext(req.Context(), http.MethodPost, where.String(), bytes.NewReader(out))
	if err != nil {
		return nil, err
	}
	outer.Header.Set("Content-Type", contentType)
	resp, err := t.base.RoundTrip(outer)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := c.maxAnswer() + int64(answerHead+tagSize)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != contentType {
		// Not sealed: of the other end before it knew the key, or of
		// somebody on the way.
		reason := words(raw)
		if reason == "" || resp.Header.Get("X-Quevu-Remote") == "" {
			reason = "the other end answered " + resp.Status + ", not as quevu-remote does"
		}
		return nil, &Refused{Reason: reason}
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("qremote: the answer weighs more than %d bytes", c.maxAnswer())
	}
	open, err := derive(key.Secret, salt, infoAnswer)
	if err != nil {
		return nil, err
	}
	kind, answer, err := openAnswer(open, raw)
	if err != nil {
		return nil, err
	}
	if kind == kindRefuse {
		return nil, &Refused{Reason: words(answer), Proven: true}
	}
	return http.ReadResponse(bufio.NewReader(bytes.NewReader(answer)), req)
}

// Acceptor is the side that accepts: it has the keys and the list of who
// may call. It must not be copied once it is in use.
type Acceptor struct {
	// Keys are the shared keys. It takes what is sealed with any that is
	// in force.
	Keys *Keyring
	// Grants are the tokens it accepts, and what each may do.
	Grants *Grants
	// Prefix is the start of the path that whoever is in front takes
	// away before a request arrives here, as http.StripPrefix does. A
	// call says inside its seal the path it was made to, and it is taken
	// only where that path leads: with nothing in front that changes
	// paths, Prefix is empty.
	Prefix string
	// Window is how far apart the clocks of the two machines may be for
	// a call to be taken. Zero is DefaultWindow.
	Window time.Duration
	// MaxCall is the most a call, or its answer, may weigh. Zero is
	// DefaultMax.
	MaxCall int64
	// Refused, if it is not nil, is told of every call and every stream
	// that was not accepted. It must not block.
	Refused func(Refusal)

	clock clock
	seen  seen
	begin sync.Once
	since time.Time // when it began to take calls, by its own clock
}

// began is the moment this acceptor began to take calls: the first time
// it was asked for a handler. What it remembers of the calls it took
// starts there.
func (a *Acceptor) began() time.Time {
	a.begin.Do(func() { a.since = a.clock.now().Truncate(time.Millisecond) })
	return a.since
}

func (a *Acceptor) window() time.Duration {
	if a.Window > 0 {
		return a.Window
	}
	return DefaultWindow
}

func (a *Acceptor) maxCall() int64 {
	if a.MaxCall > 0 {
		return a.MaxCall
	}
	return DefaultMax
}

func (a *Acceptor) told(r *http.Request, name, reason string) {
	if a.Refused != nil {
		a.Refused(Refusal{Addr: r.RemoteAddr, Path: r.URL.Path, Name: name, Reason: reason})
	}
}

type peerKey struct{}

// PeerOfRequest says who made a call, to the handler that an Acceptor
// gave it to.
func PeerOfRequest(r *http.Request) (Peer, bool) {
	p, ok := r.Context().Value(peerKey{}).(Peer)
	return p, ok
}

// Handler takes the calls that arrive at an address and gives to next
// the request each one carries, once it is known who calls and that the
// token may do what need says. need may be empty: then any token that is
// accepted will do. next sees the request as if it had been made to it,
// and what it answers goes back sealed.
//
// What is not a call sealed by a Caller with a key in force never
// reaches next.
//
// A call is taken once: the acceptor remembers the ones it took, and one
// that arrives again is refused. It remembers them since it began, so a
// call that says it was made before that is refused as well, and is to
// be made again: it could be a copy of one that an acceptor that ran
// before this one took.
func (a *Acceptor) Handler(next http.Handler, need string) http.Handler {
	a.began()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.serveCall(w, r, next, need) })
}

// no refuses in the clear: the caller has proved nothing yet.
func (a *Acceptor) no(w http.ResponseWriter, r *http.Request, status int, reason string) {
	a.told(r, "", reason)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Quevu-Remote", "1")
	w.WriteHeader(status)
	io.WriteString(w, reason)
}

func (a *Acceptor) serveCall(w http.ResponseWriter, r *http.Request, next http.Handler, need string) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != contentType {
		a.no(w, r, http.StatusBadRequest, "this address takes sealed calls only")
		return
	}
	max := a.maxCall()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max+int64(callHead+tagSize)+0x10000))
	if err != nil {
		a.no(w, r, http.StatusRequestEntityTooLarge, "the call is too large or was cut short")
		return
	}
	if len(raw) < callHead+tagSize || string(raw[:len(magic)]) != magic || raw[len(magic)] != kindCall {
		a.no(w, r, http.StatusBadRequest, "not a sealed call")
		return
	}
	id := binary.BigEndian.Uint32(raw[len(magic)+1:])
	salt := raw[callHead-saltSize : callHead]
	now := a.clock.now()
	if a.Keys == nil || a.Grants == nil {
		a.no(w, r, http.StatusForbidden, "nobody is accepted here")
		return
	}
	key, err := a.Keys.find(id, now)
	if err != nil {
		a.no(w, r, http.StatusForbidden, err.Error())
		return
	}
	open, err := derive(key.Secret, salt, infoCall)
	if err != nil {
		a.no(w, r, http.StatusInternalServerError, "no cipher")
		return
	}
	plain, err := open.Open(nil, zeroNonce[:], raw[callHead:], raw[:callHead])
	if err != nil {
		a.no(w, r, http.StatusForbidden, fmt.Sprintf("not sealed with key %d", id))
		return
	}

	// From here on the caller has the key, and it is answered sealed.
	seal, err := derive(key.Secret, salt, infoAnswer)
	if err != nil {
		a.no(w, r, http.StatusInternalServerError, "no cipher")
		return
	}
	send := func(kind byte, body []byte) {
		out := sealAnswer(seal, kind, body)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		w.Write(out)
	}
	name := ""
	refuse := func(reason string) {
		a.told(r, name, reason)
		send(kindRefuse, []byte(reason))
	}
	if len(plain) < 10 {
		refuse("not a call")
		return
	}
	at := time.UnixMilli(int64(binary.BigEndian.Uint64(plain)))
	n := int(binary.BigEndian.Uint16(plain[8:]))
	if len(plain) < 10+n {
		refuse("not a call")
		return
	}
	token, rest := plain[10:10+n], plain[10+n:]
	if d := now.Sub(at).Abs(); d > a.window() {
		refuse(fmt.Sprintf("the clocks of the two machines are %s apart, and no more than %s is taken", d.Round(time.Second), a.window()))
		return
	}
	peer, err := a.Grants.admit(token, need, now)
	name = peer.Name
	if err != nil {
		refuse(err.Error())
		return
	}
	if since := a.began(); at.Before(since) {
		// Nothing is remembered from before: it could be a copy.
		refuse(fmt.Sprintf("the call says it was made %s before this end started, which cannot know whether it was taken already: make it again", since.Sub(at).Round(time.Millisecond)))
		return
	}
	if !a.seen.add(salt, at.Add(a.window()), now) {
		refuse("this call was already taken")
		return
	}
	inner, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rest)))
	if err != nil {
		refuse("not a call")
		return
	}
	if here := a.Prefix + r.URL.Path; inner.URL.Path != here {
		refuse(fmt.Sprintf("the call was made to %s and has arrived at %s", inner.URL.Path, here))
		return
	}
	peer.Addr = r.RemoteAddr
	inner = inner.WithContext(context.WithValue(r.Context(), peerKey{}, peer))
	inner.RemoteAddr = r.RemoteAddr
	inner.TLS = r.TLS

	rec := &recorder{header: make(http.Header), max: max}
	next.ServeHTTP(rec, inner)
	if rec.over {
		refuse(fmt.Sprintf("the answer weighs more than %d bytes", max))
		return
	}
	var buf bytes.Buffer
	if err := rec.response().Write(&buf); err != nil {
		refuse("the answer could not be written")
		return
	}
	send(kindAnswer, buf.Bytes())
}

// recorder keeps what a handler answers, to seal it whole.
type recorder struct {
	header http.Header
	sent   http.Header // as they were when the status was written
	status int
	body   bytes.Buffer
	max    int64
	over   bool
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.sent != nil || status < 200 {
		return
	}
	r.status = status
	r.sent = r.header.Clone()
}

func (r *recorder) Write(p []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if int64(r.body.Len())+int64(len(p)) > r.max {
		r.over = true
		return 0, errors.New("qremote: the answer is too large")
	}
	return r.body.Write(p)
}

func (r *recorder) response() *http.Response {
	r.WriteHeader(http.StatusOK)
	body := r.body.Bytes()
	if len(body) > 0 && r.sent.Get("Content-Type") == "" {
		// As a web server does when the handler does not say.
		r.sent.Set("Content-Type", http.DetectContentType(body))
	}
	return &http.Response{
		StatusCode:    r.status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        r.sent,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// seen remembers the calls that were taken, for as long as their moment
// is still good, so that none is taken twice.
type seen struct {
	mu    sync.Mutex
	until map[[16]byte]int64 // by the start of its salt: when it can be forgotten
	swept int64
}

// add notes a call, and says whether it is the first time it is seen.
func (s *seen) add(salt []byte, until, now time.Time) bool {
	var k [16]byte
	copy(k[:], salt)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = make(map[[16]byte]int64)
	}
	if _, dup := s.until[k]; dup {
		return false
	}
	s.until[k] = until.UnixMilli()
	// Now and then, what is too old to be taken anyway is forgotten.
	if at := now.UnixMilli(); at-s.swept > 30_000 || at < s.swept {
		s.swept = at
		for k, end := range s.until {
			if end < at {
				delete(s.until, k)
			}
		}
	}
	return true
}
