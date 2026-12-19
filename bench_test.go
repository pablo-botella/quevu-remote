package qremote

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// How much a stream carries, sealed, over HTTPS on this machine.
func BenchmarkStream(b *testing.B) {
	p := newPair(&testing.T{})
	l := p.acceptor.Listen(View)
	srv := tlsServer(l)
	defer srv.Close()
	c := p.caller(&testing.T{}, "view", srv)
	here, err := c.Dial(context.Background(), srv.URL)
	if err != nil {
		b.Fatal(err)
	}
	defer here.Close()
	there, err := l.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer there.Close()
	go io.Copy(io.Discard, there)
	buf := make([]byte, 64<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for b.Loop() {
		if _, err := here.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// How long a small call takes, there and back, over HTTPS on this machine.
func BenchmarkCall(b *testing.B) {
	p := newPair(&testing.T{})
	srv := tlsServer(p.acceptor.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	}), View))
	defer srv.Close()
	client := p.caller(&testing.T{}, "view", srv).Client()
	body := strings.Repeat("x", 512)
	b.ResetTimer()
	for b.Loop() {
		resp, err := client.Post(srv.URL+"/", "text/plain", strings.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// The same call with nothing in between, to see what the seal costs.
func BenchmarkCallUnsealed(b *testing.B) {
	srv := tlsServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	}))
	defer srv.Close()
	client := srv.Client()
	body := strings.Repeat("x", 512)
	b.ResetTimer()
	for b.Loop() {
		resp, err := client.Post(srv.URL+"/", "text/plain", strings.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
