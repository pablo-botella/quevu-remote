package qremote

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Server is a web server for the addresses of an Acceptor and nothing
// else: its own door, apart from any web site the program may have. An
// Acceptor does not need it, since its handlers can be put on a mux that
// already exists; it is here because a door of its own is the better
// way, with nothing else behind it that could be reached through it.
//
//	srv := &qremote.Server{Addr: ":8443", Cert: "cert.pem", Key: "key.pem"}
//	srv.Handle("/panel", acceptor.Listen(qremote.View))
//	srv.Handle("/logs/in", acceptor.Handler(receiver, qremote.SendLogs))
//	err := srv.ListenAndServe()
type Server struct {
	// Addr is where it listens, as ":8443".
	Addr string
	// Cert and Key are the files of the certificate and of its key, in
	// PEM.
	Cert, Key string
	// TLS is used instead of the files, if it is not nil.
	TLS *tls.Config
	// Plain serves without HTTPS. What travels is still sealed and
	// nobody can change it or send it again, but anyone on the way sees
	// which addresses are called, when and how much it weighs, and can
	// cut it. It is for a machine that has the HTTPS in front, in a proxy
	// of its own.
	Plain bool

	mu  sync.Mutex
	mux *http.ServeMux
	srv *http.Server
}

// Handle puts a handler at an address, as http.ServeMux does.
func (s *Server) Handle(pattern string, h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mux == nil {
		s.mux = http.NewServeMux()
	}
	s.mux.Handle(pattern, h)
}

func (s *Server) server() (*http.Server, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srv != nil {
		return nil, errors.New("qremote: the server is already running")
	}
	if s.mux == nil {
		s.mux = http.NewServeMux()
	}
	s.srv = &http.Server{
		Addr:              s.Addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if !s.Plain {
		cfg := &tls.Config{}
		if s.TLS != nil {
			cfg = s.TLS.Clone()
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		s.srv.TLSConfig = cfg
	}
	return s.srv, nil
}

// ListenAndServe listens at Addr and serves until Shutdown or Close, and
// then returns http.ErrServerClosed.
func (s *Server) ListenAndServe() error {
	addr := s.Addr
	if addr == "" {
		addr = ":https"
		if s.Plain {
			addr = ":http"
		}
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Serve serves what arrives at a listener that is already open, with
// HTTPS unless Plain says otherwise. It closes the listener.
func (s *Server) Serve(l net.Listener) error {
	srv, err := s.server()
	if err != nil {
		l.Close()
		return err
	}
	if s.Plain {
		return srv.Serve(l)
	}
	if s.TLS == nil && (s.Cert == "" || s.Key == "") {
		l.Close()
		return errors.New("qremote: the server has no certificate, and Plain is not set")
	}
	return srv.ServeTLS(l, s.Cert, s.Key)
}

// Shutdown stops taking calls and waits for those in course, as
// http.Server does. Streams that are open are not its business any more:
// each one is closed by whoever has it.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// Close stops the server at once.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Close()
}
