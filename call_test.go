package qremote

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pair is the two ends of a channel, with the same keys, and a token of
// each kind.
type pair struct {
	keys     []Key
	acceptor *Acceptor
	refused  chan Refusal
	tokens   map[string]string // by what they may do: "view", "logs", "view,operate"
}

func newPair(t *testing.T) *pair {
	t.Helper()
	p := &pair{refused: make(chan Refusal, 64), tokens: map[string]string{}}
	k1, _ := NewKey(1, time.Now().Add(24*time.Hour))
	k2, _ := NewKey(2, time.Now().Add(48*time.Hour))
	p.keys = []Key{k1, k2}
	var grants []Grant
	for _, can := range [][]string{{View}, {SendLogs}, {View, Operate}} {
		token, g, err := NewToken("the-"+strings.Join(can, "-"), can...)
		if err != nil {
			t.Fatal(err)
		}
		p.tokens[strings.Join(can, ",")] = token
		grants = append(grants, g)
	}
	keyring, err := NewKeyring(p.keys...)
	if err != nil {
		t.Fatal(err)
	}
	list, err := NewGrants(grants...)
	if err != nil {
		t.Fatal(err)
	}
	p.acceptor = &Acceptor{Keys: keyring, Grants: list, Refused: func(r Refusal) { p.refused <- r }}
	return p
}

// caller is somebody who calls with a token, and trusts the certificate
// of a test server.
func (p *pair) caller(t *testing.T, can string, srv *httptest.Server) *Caller {
	t.Helper()
	keyring, err := NewKeyring(p.keys...)
	if err != nil {
		t.Fatal(err)
	}
	c := &Caller{Keys: keyring, Token: p.tokens[can]}
	if srv != nil && srv.TLS != nil {
		c.TLS = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	}
	return c
}

// lastRefusal is what the acceptor was told last, which must be there.
func (p *pair) lastRefusal(t *testing.T) Refusal {
	t.Helper()
	select {
	case r := <-p.refused:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("the acceptor was told of no refusal")
		return Refusal{}
	}
}

// spy keeps what really goes over the road.
type spy struct {
	base http.RoundTripper
	mu   sync.Mutex
	url  string
	body []byte
}

func (s *spy) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.url, s.body = r.URL.String(), body
	s.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	return s.base.RoundTrip(r)
}

func refusedWith(t *testing.T, err error, proven bool, word string) {
	t.Helper()
	var no *Refused
	if !errors.As(err, &no) {
		t.Fatalf("%v, want a refusal with %q", err, word)
	}
	if no.Proven != proven || !strings.Contains(no.Reason, word) {
		t.Fatalf("refused with %q (proven %v), want %q (proven %v)", no.Reason, no.Proven, word, proven)
	}
}

func TestACallGoesSealedAndComesBack(t *testing.T) {
	p := newPair(t)
	var calls atomic.Int32
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		who, ok := PeerOfRequest(r)
		w.Header().Set("X-Said", r.Header.Get("X-Say"))
		w.Header().Set("X-Who", fmt.Sprintf("%s %v %v", who.Name, who.Can, ok && who.Addr != ""))
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s?%s %s", r.Method, r.URL.Path, r.URL.RawQuery, body)
	})
	mux := http.NewServeMux()
	mux.Handle("/logs/in", p.acceptor.Handler(echo, SendLogs))
	srv := tlsServer(mux)
	defer srv.Close()

	c := p.caller(t, "logs", srv)
	road := &spy{base: srv.Client().Transport}
	client := &http.Client{Transport: c.Transport(road)}

	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/logs/in?secret=query", strings.NewReader("the secret body"))
	req.Header.Set("X-Say", "a secret header")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("X-Said") != "a secret header" ||
		string(body) != "PUT /logs/in?secret=query the secret body" {
		t.Fatalf("answered %d %q %q", resp.StatusCode, resp.Header.Get("X-Said"), body)
	}
	if got := resp.Header.Get("X-Who"); got != "the-logs [logs] true" {
		t.Fatalf("the handler saw the caller as %q", got)
	}

	// Nothing of it is seen on the road, and the query is not in the address.
	if road.url != srv.URL+"/logs/in" {
		t.Errorf("the road saw the address %s", road.url)
	}
	for _, secret := range []string{"secret", c.Token, "X-Say", "PUT"} {
		if bytes.Contains(road.body, []byte(secret)) {
			t.Errorf("the road saw %q", secret)
		}
	}

	// Without a body, and with the client the caller makes.
	resp, err = c.Client().Get(srv.URL + "/logs/in")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "GET /logs/in? " {
		t.Fatalf("answered %q", body)
	}
	resp, err = c.Client().Head(srv.URL + "/logs/in")
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("HEAD: %v, %v", resp, err)
	}
	resp.Body.Close()

	// Many at once, each with its own answer.
	var wg sync.WaitGroup
	shared := c.Client()
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			text := fmt.Sprintf("call %d", i)
			resp, err := shared.Post(srv.URL+"/logs/in", "text/plain", strings.NewReader(text))
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if body, _ := io.ReadAll(resp.Body); string(body) != "POST /logs/in? "+text {
				t.Errorf("answered %q to %q", body, text)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 43 {
		t.Errorf("the handler was called %d times, want 43", got)
	}
	select {
	case r := <-p.refused:
		t.Errorf("refused: %+v", r)
	default:
	}
}

func TestACallThatIsNotAccepted(t *testing.T) {
	p := newPair(t)
	var calls atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("big") != "" {
			w.Write(make([]byte, 4096))
			return
		}
		io.WriteString(w, "taken")
	})
	p.acceptor.MaxCall = 2048
	mux := http.NewServeMux()
	mux.Handle("/operate", p.acceptor.Handler(next, Operate))
	mux.Handle("/other", p.acceptor.Handler(next, View))
	srv := tlsServer(mux)
	defer srv.Close()
	url := srv.URL + "/operate"

	good := p.caller(t, "view,operate", srv)
	if resp, err := good.Client().Get(url); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}

	t.Run("a token that may not", func(t *testing.T) {
		_, err := p.caller(t, "view", srv).Client().Get(url)
		refusedWith(t, err, true, `not for "operate"`)
		if r := p.lastRefusal(t); r.Name != "the-view" || r.Path != "/operate" || r.Addr == "" {
			t.Errorf("the acceptor was told %+v", r)
		}
	})
	t.Run("a token nobody gave", func(t *testing.T) {
		c := p.caller(t, "view", srv)
		c.Token = "made-up"
		_, err := c.Client().Get(url)
		refusedWith(t, err, true, "not accepted")
		p.lastRefusal(t)
	})
	t.Run("a key nobody has", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		k, _ := NewKey(9, time.Now().Add(time.Hour))
		c.Keys.Set(k)
		_, err := c.Client().Get(url)
		refusedWith(t, err, false, "no key 9")
		p.lastRefusal(t)
	})
	t.Run("the number of a key and another secret", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		k, _ := NewKey(1, time.Now().Add(time.Hour))
		c.Keys.Set(k)
		_, err := c.Client().Get(url)
		refusedWith(t, err, false, "not sealed with key 1")
		p.lastRefusal(t)
	})
	t.Run("a key that is over where it arrives", func(t *testing.T) {
		p.acceptor.clock = func() time.Time { return time.Now().Add(36 * time.Hour) }
		defer func() { p.acceptor.clock = nil }()
		c := p.caller(t, "view,operate", srv)
		_, err := c.Client().Get(url)
		refusedWith(t, err, false, "key 1 has expired")
		p.lastRefusal(t)
		// The caller, on its clock, moves on to the next one in time.
		c.clock = p.acceptor.clock
		resp, err := c.Client().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
	t.Run("clocks too far apart", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		c.clock = func() time.Time { return time.Now().Add(-6 * time.Minute) }
		_, err := c.Client().Get(url)
		refusedWith(t, err, true, "apart")
		p.lastRefusal(t)
		c.clock = func() time.Time { return time.Now().Add(4 * time.Minute) }
		resp, err := c.Client().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
	t.Run("no keys at all", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		c.Keys.Set()
		if _, err := c.Client().Get(url); !errors.Is(err, ErrNoKey) {
			t.Fatalf("%v, want ErrNoKey", err)
		}
	})
	t.Run("an address that is not https", func(t *testing.T) {
		c := p.caller(t, "view,operate", srv)
		if _, err := c.Client().Get(strings.Replace(url, "https://", "http://", 1)); !errors.Is(err, errPlain) {
			t.Fatalf("%v, want the error of an address that is not https", err)
		}
	})
	t.Run("an answer too large", func(t *testing.T) {
		_, err := good.Client().Get(url + "?big=1")
		refusedWith(t, err, true, "weighs more")
		p.lastRefusal(t)
	})
	t.Run("a call too large", func(t *testing.T) {
		_, err := good.Client().Post(url, "text/plain", bytes.NewReader(make([]byte, 80_000)))
		refusedWith(t, err, false, "too large")
		p.lastRefusal(t)
	})

	before := calls.Load()
	t.Run("the same call again, and at another address", func(t *testing.T) {
		road := &spy{base: srv.Client().Transport}
		client := &http.Client{Transport: good.Transport(road)}
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, where := range []string{url, srv.URL + "/other"} {
			req, _ := http.NewRequest(http.MethodPost, where, bytes.NewReader(road.body))
			req.Header.Set("Content-Type", contentType)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			sealed, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			// It is refused sealed, to whoever has the key: no words in the clear.
			if resp.StatusCode != http.StatusOK || len(sealed) < answerHead || sealed[len(magic)] != kindRefuse {
				t.Fatalf("sent again to %s: %d %q", where, resp.StatusCode, sealed)
			}
			if r := p.lastRefusal(t); !strings.Contains(r.Reason, "already taken") && !strings.Contains(r.Reason, "has arrived at") {
				t.Errorf("sent again to %s: the acceptor was told %+v", where, r)
			}
		}
	})
	t.Run("a call made to another address", func(t *testing.T) {
		// Somebody on the way sends to /other what was made to /operate.
		road := &spy{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			r.URL.Path = "/other"
			return srv.Client().Transport.RoundTrip(r)
		})}
		_, err := (&http.Client{Transport: good.Transport(road)}).Get(url)
		refusedWith(t, err, true, "was made to /operate and has arrived at /other")
		p.lastRefusal(t)
	})
	t.Run("what is not sealed", func(t *testing.T) {
		resp, err := srv.Client().Post(url, "application/json", strings.NewReader(`{"stop":"all"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("answered %s", resp.Status)
		}
		p.lastRefusal(t)
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader("QVR1Cnot a call at all, only its first bytes, and long enough to be read as one"))
		req.Header.Set("Content-Type", contentType)
		resp, err = srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("answered %s", resp.Status)
		}
		p.lastRefusal(t)
	})
	if got := calls.Load(); got != before+1 {
		t.Errorf("the handler was called %d times more, want 1", got-before)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAnAnswerThatIsNotOfTheOtherEnd(t *testing.T) {
	p := newPair(t)
	mux := http.NewServeMux()
	mux.Handle("/in", p.acceptor.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "the answer")
	}), ""))
	srv := tlsServer(mux)
	defer srv.Close()
	c := p.caller(t, "view", srv)

	// Somebody on the way changes one byte of the answer.
	bent := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := srv.Client().Transport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body[len(body)-1] ^= 1
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	})
	if _, err := (&http.Client{Transport: c.Transport(bent)}).Get(srv.URL + "/in"); err == nil || !strings.Contains(err.Error(), "not sealed by the other end") {
		t.Fatalf("a changed answer: %v", err)
	}

	// Somebody on the way answers in its place.
	page := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway, Status: "502 Bad Gateway", Header: http.Header{"Content-Type": {"text/html"}},
			Body: io.NopCloser(strings.NewReader("<html>the server is <b>down</b></html>")),
		}, nil
	})
	_, err := (&http.Client{Transport: c.Transport(page)}).Get(srv.URL + "/in")
	refusedWith(t, err, false, "502 Bad Gateway")
	forged := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{"Content-Type": {contentType}},
			Body: io.NopCloser(strings.NewReader("QVR1A" + strings.Repeat("x", 64))),
		}, nil
	})
	if _, err := (&http.Client{Transport: c.Transport(forged)}).Get(srv.URL + "/in"); err == nil || !strings.Contains(err.Error(), "not sealed by the other end") {
		t.Fatalf("a made-up answer: %v", err)
	}
}

func TestACallWithoutHTTPSWhenItIsAsked(t *testing.T) {
	p := newPair(t)
	p.acceptor.Prefix = "/api"
	mux := http.NewServeMux()
	mux.Handle("/api/", http.StripPrefix("/api", p.acceptor.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "plain road, sealed call: "+r.URL.Path)
	}), View)))
	srv := plainServer(mux)
	defer srv.Close()
	c := p.caller(t, "view", nil)
	c.Plain = true
	resp, err := c.Client().Get(srv.URL + "/api/in")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// The handler sees the path as the caller made it.
	if string(body) != "plain road, sealed call: /api/in" {
		t.Fatalf("answered %q", body)
	}
}

func TestTheServerOfItsOwn(t *testing.T) {
	p := newPair(t)
	srv := &Server{Addr: "127.0.0.1:0"}
	srv.Handle("/in", p.acceptor.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), ""))
	if err := srv.ListenAndServe(); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Fatalf("with no certificate: %v", err)
	}

	// With the certificate of a test server, and a door of its own.
	lent := httptest.NewUnstartedServer(nil)
	lent.StartTLS()
	cfg := &tls.Config{Certificates: lent.TLS.Certificates}
	trust := lent.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	lent.Close()

	own := &Server{TLS: cfg}
	own.Handle("/in", p.acceptor.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "its own door")
	}), View))
	l, err := newLocalListener()
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- own.Serve(l) }()
	c := p.caller(t, "view", nil)
	c.TLS = trust
	resp, err := c.Client().Get("https://" + l.Addr().String() + "/in")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "its own door" {
		t.Fatalf("answered %q", body)
	}
	own.Close()
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("the server ended with %v", err)
	}
}

// An acceptor that starts again remembers nothing of the calls that the
// one before it took, so it takes none that says it was made before it
// started.
func TestACallFromBeforeTheAcceptorStarted(t *testing.T) {
	p := newPair(t)
	var calls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	srv := tlsServer(p.acceptor.Handler(h, View))
	defer srv.Close()
	road := &spy{base: srv.Client().Transport}
	get := func(client *http.Client, url string) error {
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}
	if err := get(&http.Client{Transport: p.caller(t, "view", srv).Transport(road)}, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}

	// The program stops and starts again: the same keys, the same list of
	// who may call, and nothing remembered.
	time.Sleep(5 * time.Millisecond)
	again := &Acceptor{Keys: p.acceptor.Keys, Grants: p.acceptor.Grants, Refused: p.acceptor.Refused}
	srv2 := tlsServer(again.Handler(h, View))
	defer srv2.Close()
	req, _ := http.NewRequest(http.MethodPost, srv2.URL+"/", bytes.NewReader(road.body))
	req.Header.Set("Content-Type", contentType)
	resp, err := srv2.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(sealed) < answerHead || sealed[len(magic)] != kindRefuse {
		t.Fatalf("the copy: %d %q", resp.StatusCode, sealed)
	}
	if r := p.lastRefusal(t); !strings.Contains(r.Reason, "before this end started") || r.Name != "the-view" {
		t.Fatalf("the acceptor was told %+v", r)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the handler ran %d times", n)
	}

	// A call made now is taken.
	c := p.caller(t, "view", srv2)
	if err := get(c.Client(), srv2.URL+"/"); err != nil {
		t.Fatal(err)
	}
	// A caller whose clock runs behind is told to call again...
	c.clock = func() time.Time { return time.Now().Add(-time.Minute) }
	refusedWith(t, get(c.Client(), srv2.URL+"/"), true, "before this end started")
	p.lastRefusal(t)
	// ...until this end has been there for longer than that.
	again.since = again.since.Add(-2 * time.Minute)
	if err := get(c.Client(), srv2.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 3 {
		t.Fatalf("the handler ran %d times", n)
	}
}
