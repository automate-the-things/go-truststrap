// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package bootstrapserver serves a CA bundle over TLS 1.3 to clients that do
// not have the CA yet.
//
// One handler answers every client; the forms differ only in who checks whom:
//
//   - One-sided: the client checks the server's key against a pin, or its
//     certificate against a DANE record or a trust store. The server does not
//     know the client.
//   - Two-sided: with Config.ClientPin set, the server also checks the client's
//     key against that pin inside the handshake and serves nobody else.
//
// The caller brings the certificate and a crypto.Signer for its key. The
// server limits the number of open connections and the rate of new ones per IP
// address, before it spends a handshake on them.
package bootstrapserver

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

const (
	// DefaultListenAddr is the TCP address the server binds by default.
	DefaultListenAddr = ":8443"

	// DefaultMaxConnections is the default limit on open connections.
	DefaultMaxConnections = 100

	// MaxMaxConnections is the highest limit on open connections New accepts.
	MaxMaxConnections = 10000

	// DefaultReadTimeout is the default time a client has for its handshake,
	// and again for its request.
	DefaultReadTimeout = 10 * time.Second

	// DefaultWriteTimeout is the default time the server has to answer a
	// request.
	DefaultWriteTimeout = 10 * time.Second

	// DefaultRateLimit is the default number of new connections per second and
	// IP address.
	DefaultRateLimit = 10.0

	// DefaultRateBurst is the default number of connections one IP address may
	// open at once.
	DefaultRateBurst = 20

	// maxHeaderBytes bounds a request's header. A bundle request needs a few
	// hundred bytes.
	maxHeaderBytes = 16 << 10

	// rateEntryAge is how long an idle address keeps its rate limiter, and
	// rateCleanupInterval how often idle ones are dropped.
	rateEntryAge        = 5 * time.Minute
	rateCleanupInterval = time.Minute
)

// Config configures a Server.
type Config struct {
	// ListenAddr is the TCP address to bind. Default: DefaultListenAddr.
	ListenAddr string

	// Certificate is the server's certificate chain. Its PrivateKey must be a
	// crypto.Signer for the leaf's key. The server never closes or destroys the
	// key; the caller may do so once Stop has returned nil. Required.
	Certificate tls.Certificate

	// ClientPin is the hex-encoded SHA-256 SPKI pin of the one client to serve.
	// Setting it selects the two-sided form. Empty means the one-sided form.
	ClientPin string

	// KeyExchangeGroups are the key-exchange groups to accept. Empty means the
	// standard library's default, which puts hybrid post-quantum groups first.
	KeyExchangeGroups []tls.CurveID

	// BundleProvider gives the CA bundle; see HandlerConfig. Required.
	BundleProvider truststrap.BundleProvider

	// BundlePath is the path the bundle is served at. Default:
	// DefaultBundlePath.
	BundlePath string

	// MaxConnections limits the number of open connections. A connection over
	// the limit is closed. Zero or less means DefaultMaxConnections; more than
	// MaxMaxConnections is an error.
	MaxConnections int

	// ReadTimeout bounds the handshake, and again the request. Default:
	// DefaultReadTimeout.
	ReadTimeout time.Duration

	// WriteTimeout bounds the answer. Default: DefaultWriteTimeout.
	WriteTimeout time.Duration

	// RateLimit is the number of new connections per second one IP address may
	// open. Default: DefaultRateLimit.
	RateLimit float64

	// RateBurst is the number of connections one IP address may open at once
	// before RateLimit applies. Default: DefaultRateBurst.
	RateBurst int

	// Logger receives the server's log. Default: slog.Default().
	Logger *slog.Logger
}

// withDefaults returns a copy of cfg with every unset field filled in.
func (cfg *Config) withDefaults() (Config, error) {
	if cfg == nil {
		return Config{}, &Error{Kind: ErrInvalidConfig, Detail: "no configuration"}
	}
	c := *cfg
	if c.ListenAddr == "" {
		c.ListenAddr = DefaultListenAddr
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = DefaultMaxConnections
	}
	if c.MaxConnections > MaxMaxConnections {
		return Config{}, &Error{Kind: ErrInvalidConfig, Detail: "max connections " +
			strconv.Itoa(c.MaxConnections) + " is over " + strconv.Itoa(MaxMaxConnections)}
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = DefaultReadTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = DefaultWriteTimeout
	}
	if c.RateLimit <= 0 {
		c.RateLimit = DefaultRateLimit
	}
	if c.RateBurst <= 0 {
		c.RateBurst = DefaultRateBurst
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c, nil
}

// tlsConfig builds the TLS configuration of the form cfg asks for.
func (cfg *Config) tlsConfig() (*tls.Config, error) {
	var (
		tlsConfig *tls.Config
		err       error
	)
	if cfg.ClientPin == "" {
		tlsConfig, err = spkipin.NewServerTLSConfig(cfg.Certificate, cfg.KeyExchangeGroups...)
	} else {
		tlsConfig, err = spkipin.NewMutualServerTLSConfig(&spkipin.MutualConfig{
			Certificate:       cfg.Certificate,
			PeerPin:           cfg.ClientPin,
			KeyExchangeGroups: cfg.KeyExchangeGroups,
		})
	}
	if err != nil {
		return nil, &Error{Kind: ErrInvalidConfig, Err: err}
	}
	tlsConfig.NextProtos = []string{"http/1.1"}
	return tlsConfig, nil
}

// Server serves a CA bundle over TLS 1.3.
//
// A Server is single-use: once Start has succeeded, every later Start returns
// ErrAlreadyStarted, also after Stop. A caller that listens again builds a new
// Server. This keeps the state of two runs from ever meeting.
type Server struct {
	config Config
	http   *http.Server

	// mu guards bound, which is the listener between Listen and Start or Stop,
	// and the one lifecycle transition. Start writes the fields after bound
	// once, before it releases mu, and nothing writes them again.
	mu       sync.Mutex
	bound    net.Listener
	started  bool
	listener *limitListener
	drained  chan struct{}

	// wg counts the accept loop and every open connection.
	wg       sync.WaitGroup
	teardown sync.Once
}

// New creates a Server. It copies cfg and binds nothing.
func New(cfg *Config) (*Server, error) {
	config, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	tlsConfig, err := config.tlsConfig()
	if err != nil {
		return nil, err
	}
	handler, err := NewHandler(&HandlerConfig{
		BundleProvider: config.BundleProvider,
		BundlePath:     config.BundlePath,
		Logger:         config.Logger,
	})
	if err != nil {
		return nil, err
	}

	s := &Server{config: config}
	s.http = &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: config.ReadTimeout,
		ReadTimeout:       config.ReadTimeout,
		WriteTimeout:      config.WriteTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnState:         s.trackConnection,
		ErrorLog:          slog.NewLogLogger(config.Logger.Handler(), slog.LevelWarn),
	}
	// One request per connection. The limits count connections, so this makes
	// them count requests too, and a drain waits for no idle client.
	s.http.SetKeepAlivesEnabled(false)
	return s, nil
}

// Listen binds the listen address and serves nothing yet. A caller uses it to
// find out that the address is free before it does what depends on that; Start
// then serves, and Stop gives the address back. Clients that connect before
// Start wait. Listen on a bound server does nothing. A Listen that cannot bind
// returns ErrListen and may be repeated.
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return &Error{Kind: ErrAlreadyStarted}
	}
	return s.bind()
}

// bind binds the listen address unless it is bound. The caller holds mu.
func (s *Server) bind() error {
	if s.bound != nil {
		return nil
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", s.config.ListenAddr)
	if err != nil {
		return &Error{Kind: ErrListen, Err: err}
	}
	s.bound = listener
	return nil
}

// Start serves in the background. It binds the listen address if Listen has
// not. A Start that cannot bind returns ErrListen and may be repeated.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return &Error{Kind: ErrAlreadyStarted}
	}
	if err := s.bind(); err != nil {
		return err
	}
	inner := s.bound
	s.bound = nil
	s.listener = &limitListener{
		Listener: inner,
		limiter:  newRateLimiter(s.config.RateLimit, s.config.RateBurst, rateEntryAge, rateCleanupInterval),
		slots:    make(chan struct{}, s.config.MaxConnections),
		logger:   s.config.Logger,
		stopping: make(chan struct{}),
	}
	s.drained = make(chan struct{})
	s.started = true

	// The accept loop is counted before mu is released, and each connection is
	// counted from the accept loop. So wg reaches zero only when nothing is left
	// and nothing more can come.
	s.wg.Add(1)
	go s.serve(tls.NewListener(s.listener, s.http.TLSConfig))

	s.config.Logger.Info("bootstrap server started", "addr", inner.Addr().String(),
		"two_sided", s.config.ClientPin != "", "max_connections", s.config.MaxConnections)
	return nil
}

// serve runs the accept loop until the listener is closed.
func (s *Server) serve(listener net.Listener) {
	defer s.wg.Done()

	err := s.http.Serve(listener)
	select {
	case <-s.listener.stopping:
	default:
		s.config.Logger.Error("bootstrap server stopped accepting", "error", err)
	}
}

// trackConnection counts a connection for as long as the HTTP server works on
// it. StateNew arrives on the accept loop; StateClosed is the last thing a
// connection's goroutine does, so no key is in use after it.
func (s *Server) trackConnection(_ net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		s.wg.Add(1)
	case http.StateClosed:
		s.listener.release()
		s.wg.Done()
	default:
	}
}

// Stop closes the listener and waits until every open connection is done. After
// Listen without Start it only closes the listener.
//
// Nil means that nothing uses the server's key any more. If ctx ends first,
// Stop returns ErrShutdownIncomplete, and a connection may still use it. Stop
// may be called by several goroutines and more than once; each call waits under
// its own ctx.
func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	started, bound := s.started, s.bound
	s.bound = nil
	s.mu.Unlock()
	if bound != nil {
		if err := bound.Close(); err != nil {
			return &Error{Kind: ErrListen, Err: err}
		}
		return nil
	}
	if !started {
		return &Error{Kind: ErrNotStarted}
	}

	s.teardown.Do(func() {
		s.listener.shutdown()
		go func() {
			s.wg.Wait()
			s.config.Logger.Info("bootstrap server stopped")
			close(s.drained)
		}()
	})

	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
	}
	// Both may have been ready, and select picks one at random.
	select {
	case <-s.drained:
		return nil
	default:
		return &Error{Kind: ErrShutdownIncomplete, Err: ctx.Err()}
	}
}

// Addr returns the address the server is bound to, or nil before Listen or
// Start.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound != nil {
		return s.bound.Addr()
	}
	if !s.started {
		return nil
	}
	return s.listener.Addr()
}
