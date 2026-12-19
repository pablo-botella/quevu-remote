package qremote

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
)

// newLocalListener listens on a port of this machine that is free.
func newLocalListener() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

// tlsServer is a web server of test with HTTPS, which says nothing of the
// connections that are cut on it: the tests cut many on purpose.
func tlsServer(h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	return srv
}

// plainServer is the same without HTTPS.
func plainServer(h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	return srv
}
