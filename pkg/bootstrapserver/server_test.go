// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

// staticResolver answers every TLSA lookup with the same records.
type staticResolver []*dane.TLSARecord

func (r staticResolver) LookupTLSA(context.Context, string, uint16) ([]*dane.TLSARecord, error) {
	return r, nil
}

// fetchPinned fetches in the one-sided form, or in the two-sided form when
// client is set.
func fetchPinned(t *testing.T, srv *Server, pin string, client *tls.Certificate, req *truststrap.CABundleRequest) ([]byte, error) {
	t.Helper()
	b, err := truststrap.NewSPKIBootstrapper(&truststrap.SPKIConfig{
		ServerURL: serverURL(srv), SPKIPinSHA256: pin, Certificate: client, Logger: discardLogger()})
	require.NoError(t, err)
	return fetch(t, b, req)
}

func fetch(t *testing.T, b truststrap.Bootstrapper, req *truststrap.CABundleRequest) ([]byte, error) {
	t.Helper()
	defer func() { require.NoError(t, b.Close()) }()
	resp, err := b.FetchCABundle(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return resp.BundlePEM, nil
}

func TestServer_EveryClientForm(t *testing.T) {
	want := string(certificatePEM(testCA))
	server, client := newPeer(t), newPeer(t)

	t.Run("one-sided pin", func(t *testing.T) {
		got, err := fetchPinned(t, startServer(t, testConfig(server)), server.pin, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	})
	t.Run("two-sided pin", func(t *testing.T) {
		cfg := testConfig(server)
		cfg.ClientPin = client.pin
		got, err := fetchPinned(t, startServer(t, cfg), server.pin, &client.cert, nil)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	})
	t.Run("DANE record", func(t *testing.T) {
		sum := sha256.Sum256(testCA.RawSubjectPublicKeyInfo)
		b, err := truststrap.NewDANEBootstrapper(&truststrap.DANEConfig{
			ServerURL: serverURL(startServer(t, testConfig(server))),
			Resolver: staticResolver{{Usage: dane.UsageDANETA, Selector: dane.SelectorSPKI,
				MatchingType: dane.MatchingSHA256, CertData: sum[:]}},
			Logger: discardLogger()})
		require.NoError(t, err)
		got, err := fetch(t, b, nil)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	})
	t.Run("trust store", func(t *testing.T) {
		b, err := truststrap.NewDirectBootstrapper(&truststrap.DirectConfig{
			ServerURL: serverURL(startServer(t, testConfig(server))), Logger: discardLogger()})
		require.NoError(t, err)
		got, err := fetch(t, b, nil)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	})
}

// countingProvider counts how often the server asks for the bundle.
type countingProvider struct {
	staticProvider
	calls atomic.Int32
}

func (p *countingProvider) CABundle() ([]byte, error) {
	p.calls.Add(1)
	return p.staticProvider.CABundle()
}

func TestServer_TwoSidedServesNobodyElse(t *testing.T) {
	server, client, other := newPeer(t), newPeer(t), newPeer(t)
	// A stranger that sends the paired client's certificate after its own.
	borrowed := other.cert
	borrowed.Certificate = [][]byte{other.cert.Certificate[0], client.cert.Certificate[0]}

	provider := &countingProvider{staticProvider: staticProvider{bundle: certificatePEM(testCA)}}
	cfg := testConfig(server)
	cfg.ClientPin = client.pin
	cfg.BundleProvider = provider
	srv := startServer(t, cfg)

	for name, cert := range map[string]*tls.Certificate{
		"another key": &other.cert, "no certificate": nil, "the pinned certificate as a further one": &borrowed,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := fetchPinned(t, srv, server.pin, cert, nil)
			require.ErrorIs(t, err, truststrap.ErrFetchFailed)
			assert.Empty(t, got)
		})
	}
	assert.Zero(t, provider.calls.Load(), "a refused client must not reach the bundle")
}

// The server has the pinned key but runs the one-sided form, so a two-sided
// client must not take its bundle.
func TestServer_TwoSidedClientRefusesOneSidedServer(t *testing.T) {
	server, client := newPeer(t), newPeer(t)
	provider := &countingProvider{staticProvider: staticProvider{bundle: certificatePEM(testCA)}}
	cfg := testConfig(server)
	cfg.BundleProvider = provider

	got, err := fetchPinned(t, startServer(t, cfg), server.pin, &client.cert, nil)
	require.ErrorIs(t, err, spkipin.ErrClientCertificateNotRequested)
	require.ErrorIs(t, err, truststrap.ErrFetchFailed)
	assert.Empty(t, got)
	assert.Zero(t, provider.calls.Load(), "the client must send no request")
}

func TestServer_ClientRefusesAnotherServerKey(t *testing.T) {
	srv := startServer(t, testConfig(newPeer(t)))
	_, err := fetchPinned(t, srv, newPeer(t).pin, nil, nil)
	require.ErrorIs(t, err, spkipin.ErrSPKIPinMismatch)
}

func TestServer_RefusesTLS12(t *testing.T) {
	server, client := newPeer(t), newPeer(t)
	mutual := testConfig(server)
	mutual.ClientPin = client.pin

	for name, cfg := range map[string]*Config{"one-sided": testConfig(server), "two-sided": mutual} {
		t.Run(name, func(t *testing.T) {
			tlsConfig, err := spkipin.NewPinnedTLSConfig(server.pin)
			require.NoError(t, err)
			tlsConfig.Certificates = []tls.Certificate{client.cert}
			tlsConfig.MinVersion, tlsConfig.MaxVersion = tls.VersionTLS12, tls.VersionTLS12

			dialer := &tls.Dialer{Config: tlsConfig}
			conn, err := dialer.DialContext(t.Context(), "tcp", startServer(t, cfg).Addr().String())
			if err == nil {
				conn.Close()
			}
			require.ErrorContains(t, err, "protocol version")
		})
	}
}

func TestServer_KeyExchangeGroups(t *testing.T) {
	server := newPeer(t)
	classical := testConfig(server)
	classical.KeyExchangeGroups = []tls.CurveID{tls.CurveP256}

	for name, tc := range map[string]struct {
		cfg  *Config
		want []tls.CurveID
	}{
		"default is hybrid": {testConfig(server), []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}},
		"classical list":    {classical, []tls.CurveID{tls.CurveP256}},
	} {
		t.Run(name, func(t *testing.T) {
			tlsConfig, err := spkipin.NewPinnedTLSConfig(server.pin)
			require.NoError(t, err)
			conn, err := (&tls.Dialer{Config: tlsConfig}).DialContext(t.Context(), "tcp", startServer(t, tc.cfg).Addr().String())
			require.NoError(t, err)
			defer conn.Close()
			tlsConn, ok := conn.(*tls.Conn)
			require.True(t, ok)
			assert.Contains(t, tc.want, tlsConn.ConnectionState().CurveID)
		})
	}
}

func TestServer_ErrorsReachTheClient(t *testing.T) {
	server := newPeer(t)
	large := testConfig(server)
	large.BundleProvider = staticProvider{bundle: oversizedBundle()}

	for name, tc := range map[string]struct {
		cfg     *Config
		req     *truststrap.CABundleRequest
		status  int
		message string
	}{
		"over the limit": {large, nil, http.StatusInternalServerError, "the CA bundle is over the limit of 1048576 bytes"},
		"unknown filter": {testConfig(server), &truststrap.CABundleRequest{Algorithm: "x"}, http.StatusBadRequest, `unknown algorithm "x"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := fetchPinned(t, startServer(t, tc.cfg), server.pin, nil, tc.req)
			var serverErr *spkipin.ServerError
			require.ErrorAs(t, err, &serverErr)
			assert.Equal(t, tc.status, serverErr.StatusCode)
			assert.Equal(t, tc.message, serverErr.Message)
		})
	}
}

func dialTCP(t *testing.T, srv *Server) net.Conn {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// closedByServer reports whether the server closed conn within the wait.
func closedByServer(t *testing.T, conn net.Conn, wait time.Duration) bool {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(wait)))
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	return !errors.As(err, &netErr) || !netErr.Timeout()
}

func TestServer_ConnectionLimit(t *testing.T) {
	server := newPeer(t)
	cfg := testConfig(server)
	cfg.MaxConnections = 2
	srv := startServer(t, cfg)

	// Two clients that connect and send nothing hold both slots.
	first, second := dialTCP(t, srv), dialTCP(t, srv)
	require.Eventually(t, func() bool { return len(srv.listener.slots) == 2 }, 5*time.Second, time.Millisecond)

	assert.True(t, closedByServer(t, dialTCP(t, srv), 5*time.Second), "the third connection must be closed")
	assert.False(t, closedByServer(t, first, 50*time.Millisecond), "an admitted connection must stay open")

	// A slot given back is usable again, once per connection.
	require.NoError(t, first.Close())
	require.Eventually(t, func() bool { return len(srv.listener.slots) == 1 }, 5*time.Second, time.Millisecond)
	for range 3 {
		_, err := fetchPinned(t, srv, server.pin, nil, nil)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return len(srv.listener.slots) == 1 }, 5*time.Second, time.Millisecond)
	}
	require.NoError(t, second.Close())
}

func TestServer_RateLimit(t *testing.T) {
	server := newPeer(t)
	cfg := testConfig(server)
	cfg.RateLimit = 0.001
	cfg.RateBurst = 2
	srv := startServer(t, cfg)

	for range cfg.RateBurst {
		_, err := fetchPinned(t, srv, server.pin, nil, nil)
		require.NoError(t, err)
	}
	_, err := fetchPinned(t, srv, server.pin, nil, nil)
	require.ErrorIs(t, err, truststrap.ErrFetchFailed)
}

func TestServer_SilentClientIsDropped(t *testing.T) {
	cfg := testConfig(newPeer(t))
	cfg.ReadTimeout = 50 * time.Millisecond
	assert.True(t, closedByServer(t, dialTCP(t, startServer(t, cfg)), 5*time.Second))
}

func TestServer_OneRequestPerConnection(t *testing.T) {
	server := newPeer(t)
	srv := startServer(t, testConfig(server))
	tlsConfig, err := spkipin.NewPinnedTLSConfig(server.pin)
	require.NoError(t, err)
	conn, err := (&tls.Dialer{Config: tlsConfig}).DialContext(t.Context(), "tcp", srv.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET "+DefaultBundlePath+" HTTP/1.1\r\nHost: localhost\r\n\r\n")
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(conn)
	require.NoError(t, err, "the server must close after the answer")
}

func TestNew_Invalid(t *testing.T) {
	server := newPeer(t)
	for name, edit := range map[string]func(*Config){
		"no certificate":        func(c *Config) { c.Certificate = tls.Certificate{} },
		"bad client pin":        func(c *Config) { c.ClientPin = "zz" },
		"no bundle provider":    func(c *Config) { c.BundleProvider = nil },
		"bad bundle path":       func(c *Config) { c.BundlePath = "x" },
		"too many connections":  func(c *Config) { c.MaxConnections = MaxMaxConnections + 1 },
		"far too many of those": func(c *Config) { c.MaxConnections = MaxMaxConnections * 2 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(server)
			edit(cfg)
			_, err := New(cfg)
			require.ErrorIs(t, err, ErrInvalidConfig)
		})
	}
	_, err := New(nil)
	require.ErrorIs(t, err, ErrInvalidConfig)
}

func TestNew_Defaults(t *testing.T) {
	cfg := &Config{Certificate: newPeer(t).cert, BundleProvider: staticProvider{}}
	srv, err := New(cfg)
	require.NoError(t, err)
	assert.Equal(t, DefaultListenAddr, srv.config.ListenAddr)
	assert.Equal(t, DefaultMaxConnections, srv.config.MaxConnections)
	assert.Equal(t, DefaultReadTimeout, srv.config.ReadTimeout)
	assert.Equal(t, DefaultWriteTimeout, srv.config.WriteTimeout)
	assert.InDelta(t, DefaultRateLimit, srv.config.RateLimit, 0)
	assert.Equal(t, DefaultRateBurst, srv.config.RateBurst)
	assert.NotNil(t, srv.config.Logger)
	assert.Empty(t, cfg.ListenAddr, "the caller's configuration is not changed")
	assert.Nil(t, srv.Addr())

	cfg.MaxConnections = MaxMaxConnections
	_, err = New(cfg)
	require.NoError(t, err)
}

// ended returns a context that is already done.
func ended(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func TestServer_StopBeforeStart(t *testing.T) {
	srv, err := New(testConfig(newPeer(t)))
	require.NoError(t, err)
	require.ErrorIs(t, srv.Stop(t.Context()), ErrNotStarted)
}

// Nil from Stop lets the caller destroy the key, so a connection that is still
// open must keep every caller from getting it, each under its own deadline.
func TestServer_StopWaitsForOpenConnections(t *testing.T) {
	srv := startServer(t, testConfig(newPeer(t)))
	conn := dialTCP(t, srv)
	require.Eventually(t, func() bool { return len(srv.listener.slots) == 1 }, 5*time.Second, time.Millisecond)

	waiting := make(chan error, 1)
	go func() { waiting <- srv.Stop(context.Background()) }()

	for range 2 {
		err := srv.Stop(ended(t))
		require.ErrorIs(t, err, ErrShutdownIncomplete)
		require.ErrorIs(t, err, context.Canceled)
	}
	require.ErrorIs(t, srv.Start(), ErrAlreadyStarted, "an incomplete shutdown does not free the server")
	select {
	case err := <-waiting:
		t.Fatalf("Stop returned %v with a connection open", err)
	case <-time.After(20 * time.Millisecond):
	}

	require.NoError(t, conn.Close())
	require.NoError(t, <-waiting)
	require.ErrorIs(t, srv.Start(), ErrAlreadyStarted)
	// Both cases of Stop's select are ready now. One call would pass half of the
	// time without the second look at the drain.
	for range 200 {
		require.NoError(t, srv.Stop(ended(t)))
	}
}

func TestServer_StopConcurrent(t *testing.T) {
	srv := startServer(t, testConfig(newPeer(t)))
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- srv.Stop(context.Background()) }()
	}
	for range cap(results) {
		require.NoError(t, <-results)
	}
}

func TestServer_StartIsSingleUse(t *testing.T) {
	srv := startServer(t, testConfig(newPeer(t)))
	require.ErrorIs(t, srv.Start(), ErrAlreadyStarted)
}

func TestServer_Listen(t *testing.T) {
	server := newPeer(t)
	srv, err := New(testConfig(server))
	require.NoError(t, err)
	require.NoError(t, srv.Listen())
	addr := srv.Addr().String()
	require.NoError(t, srv.Listen(), "a bound server stays bound")
	assert.Equal(t, addr, srv.Addr().String())

	taken := testConfig(server)
	taken.ListenAddr = addr
	other, err := New(taken)
	require.NoError(t, err)
	require.ErrorIs(t, other.Listen(), ErrListen)

	// Stop gives the address back, and the server that failed can have it.
	require.NoError(t, srv.Stop(t.Context()))
	assert.Nil(t, srv.Addr())
	require.NoError(t, other.Listen())
	require.NoError(t, other.Start())
	t.Cleanup(func() { require.NoError(t, other.Stop(context.Background())) })
	assert.Equal(t, addr, other.Addr().String())
	require.ErrorIs(t, other.Listen(), ErrAlreadyStarted)
	_, err = fetchPinned(t, other, server.pin, nil, nil)
	require.NoError(t, err)
}

func TestServer_FailedStartMayBeRepeated(t *testing.T) {
	server := newPeer(t)
	occupant := startServer(t, testConfig(server))
	cfg := testConfig(server)
	cfg.ListenAddr = occupant.Addr().String()
	srv, err := New(cfg)
	require.NoError(t, err)

	require.ErrorIs(t, srv.Start(), ErrListen)
	assert.Nil(t, srv.listener, "a failed Start leaves nothing behind")
	require.NoError(t, occupant.Stop(t.Context()))
	require.NoError(t, srv.Start())
	require.NoError(t, srv.Stop(t.Context()))
}

// Stop racing Start must drain the server or say that it had not started. Run
// under -race, where a WaitGroup.Add after its Wait is reported.
func TestServer_StopRacingStart(t *testing.T) {
	server := newPeer(t)
	for range 100 {
		srv, err := New(testConfig(server))
		require.NoError(t, err)
		var startErr, stopErr error
		var racers sync.WaitGroup
		racers.Go(func() { startErr = srv.Start() })
		racers.Go(func() { stopErr = srv.Stop(context.Background()) })
		racers.Wait()

		require.NoError(t, startErr)
		if stopErr != nil {
			require.ErrorIs(t, stopErr, ErrNotStarted)
			require.NoError(t, srv.Stop(t.Context()))
		}
	}
}
