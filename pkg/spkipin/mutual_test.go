// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testPeer is one side of a pinned session: its certificate and its pin.
type testPeer struct {
	cert tls.Certificate
	pin  string
}

func newTestPeer(t *testing.T) testPeer {
	t.Helper()
	cert, key := generateTestCert(t)
	return testPeer{
		cert: tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key},
		pin:  ComputeSPKIPin(cert),
	}
}

// withExtra returns the peer sending other's certificate after its own.
func (p testPeer) withExtra(other testPeer) testPeer {
	p.cert.Certificate = [][]byte{p.cert.Certificate[0], other.cert.Certificate[0]}
	return p
}

// handshakeResult is what each side of a session saw.
type handshakeResult struct {
	client, server       tls.ConnectionState
	clientErr, serverErr error
}

// clientSide is the client of a handshake: a MutualDialer, or a oneSided.
type clientSide interface {
	Handshake(ctx context.Context, conn net.Conn) (*tls.Conn, error)
}

// oneSided is a client that has only a TLS configuration.
type oneSided struct{ config *tls.Config }

func (c oneSided) Handshake(ctx context.Context, raw net.Conn) (*tls.Conn, error) {
	conn := tls.Client(raw, c.config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// runHandshake runs one TLS handshake over loopback TCP. The client reads once
// after it, so that a refusal by the server reaches it.
func runHandshake(t *testing.T, client clientSide, serverCfg *tls.Config) handshakeResult {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	var res handshakeResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			res.serverErr = acceptErr
			return
		}
		conn := tls.Server(raw, serverCfg)
		defer conn.Close()
		if res.serverErr = conn.HandshakeContext(ctx); res.serverErr == nil {
			res.server = conn.ConnectionState()
			_, res.serverErr = conn.Write([]byte("x"))
		}
	}()

	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	require.NoError(t, err)
	conn, err := client.Handshake(ctx, raw)
	if res.clientErr = err; err == nil {
		res.client = conn.ConnectionState()
		_, res.clientErr = conn.Read(make([]byte, 1))
		conn.Close()
	}
	<-done
	return res
}

// mutualPair builds both configurations of a two-sided session.
func mutualPair(t *testing.T, client, server testPeer, clientPins, serverPins string, groups ...tls.CurveID) (*MutualDialer, *tls.Config) {
	t.Helper()
	dialer, err := NewMutualDialer(&MutualConfig{
		Certificate: client.cert, PeerPin: clientPins, KeyExchangeGroups: groups})
	require.NoError(t, err)
	serverCfg, err := NewMutualServerTLSConfig(&MutualConfig{
		Certificate: server.cert, PeerPin: serverPins, KeyExchangeGroups: groups})
	require.NoError(t, err)
	return dialer, serverCfg
}

// hybridGroups are the hybrid post-quantum groups of the standard library.
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func TestMutual_HandshakeUsesHybridGroupByDefault(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, server.pin, client.pin)

	res := runHandshake(t, clientCfg, serverCfg)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)
	assert.Equal(t, uint16(tls.VersionTLS13), res.client.Version)
	assert.Contains(t, hybridGroups, res.client.CurveID)
	assert.Equal(t, res.client.CurveID, res.server.CurveID)
}

func TestMutual_ClassicalGroupListIsHonoured(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, server.pin, client.pin, tls.CurveP384)

	res := runHandshake(t, clientCfg, serverCfg)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)
	assert.Equal(t, tls.CurveP384, res.client.CurveID)
}

func TestOneSided_GroupListIsHonoured(t *testing.T) {
	server := newTestPeer(t)
	serverCfg, err := NewServerTLSConfig(server.cert)
	require.NoError(t, err)

	defaultCfg, err := NewPinnedTLSConfig(server.pin)
	require.NoError(t, err)
	res := runHandshake(t, oneSided{defaultCfg}, serverCfg)
	require.NoError(t, res.clientErr)
	assert.Contains(t, hybridGroups, res.client.CurveID)

	classicalCfg, err := NewPinnedTLSConfig(server.pin, tls.CurveP256)
	require.NoError(t, err)
	res = runHandshake(t, oneSided{classicalCfg}, serverCfg)
	require.NoError(t, res.clientErr)
	assert.Equal(t, tls.CurveP256, res.client.CurveID)
}

func TestMutual_ClientRefusesServerKeyThatIsNotThePin(t *testing.T) {
	client, server, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, other.pin, client.pin)

	res := runHandshake(t, clientCfg, serverCfg)
	require.ErrorIs(t, res.clientErr, ErrSPKIPinMismatch)
	var mismatch *PinMismatchError
	require.ErrorAs(t, res.clientErr, &mismatch)
	assert.Equal(t, other.pin, mismatch.Expected)
	assert.Equal(t, server.pin, mismatch.Actual)
	assert.Error(t, res.serverErr)
}

func TestMutual_ServerRefusesClientKeyThatIsNotThePin(t *testing.T) {
	client, server, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, server.pin, other.pin)

	res := runHandshake(t, clientCfg, serverCfg)
	require.ErrorIs(t, res.serverErr, ErrSPKIPinMismatch)
	assert.Error(t, res.clientErr, "the client must read nothing")
}

func TestMutual_ServerRefusesClientWithoutCertificate(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	_, serverCfg := mutualPair(t, client, server, server.pin, client.pin)
	clientCfg, err := NewPinnedTLSConfig(server.pin)
	require.NoError(t, err)

	res := runHandshake(t, oneSided{clientCfg}, serverCfg)
	require.ErrorIs(t, res.serverErr, ErrNoCertificates)
	assert.Error(t, res.clientErr, "the client must read nothing")
}

// A server with the pinned key that never asks for the client's certificate runs
// the one-sided form. Concurrent sessions of one dialer do not share the answer.
func TestMutual_ClientRefusesServerThatDoesNotAsk(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	dialer, asking := mutualPair(t, client, server, server.pin, client.pin)
	silent, err := NewServerTLSConfig(server.cert)
	require.NoError(t, err)

	for range 4 {
		t.Run("sessions", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, runHandshake(t, dialer, asking).clientErr)
			require.ErrorIs(t, runHandshake(t, dialer, silent).clientErr, ErrClientCertificateNotRequested)
		})
	}
}

func TestMutualDialer_DialContext(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	dialer, serverCfg := mutualPair(t, client, server, server.pin, client.pin)
	names := make(chan string, 1)
	serverCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- hello.ServerName
		return nil, nil
	}
	url := startPinnedServer(t, serverCfg, func(http.ResponseWriter, *http.Request) {})
	_, port, err := net.SplitHostPort(strings.TrimPrefix(url, "https://"))
	require.NoError(t, err)

	conn, err := dialer.DialContext(t.Context(), "tcp4", net.JoinHostPort("localhost", port))
	require.NoError(t, err)
	assert.IsType(t, &tls.Conn{}, conn)
	require.NoError(t, conn.Close())
	assert.Equal(t, "localhost", <-names)

	_, err = dialer.DialContext(t.Context(), "tcp", "no port")
	require.Error(t, err)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = dialer.DialContext(ended, "tcp", net.JoinHostPort("127.0.0.1", port))
	require.ErrorIs(t, err, context.Canceled)
}

// A pin that names a further certificate in the message names a key the peer
// did not prove, in every form and role.
func TestPinOfAnotherCertificateDoesNotVerify(t *testing.T) {
	client, server, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)

	t.Run("one-sided", func(t *testing.T) {
		serverCfg, err := NewServerTLSConfig(server.withExtra(other).cert)
		require.NoError(t, err)
		clientCfg, err := NewPinnedTLSConfig(other.pin)
		require.NoError(t, err)
		res := runHandshake(t, oneSided{clientCfg}, serverCfg)
		require.ErrorIs(t, res.clientErr, ErrSPKIPinMismatch)
	})
	t.Run("two-sided, client checks", func(t *testing.T) {
		clientCfg, serverCfg := mutualPair(t, client, server.withExtra(other), other.pin, client.pin)
		res := runHandshake(t, clientCfg, serverCfg)
		require.ErrorIs(t, res.clientErr, ErrSPKIPinMismatch)
	})
	t.Run("two-sided, server checks", func(t *testing.T) {
		clientCfg, serverCfg := mutualPair(t, client.withExtra(other), server, server.pin, other.pin)
		res := runHandshake(t, clientCfg, serverCfg)
		require.ErrorIs(t, res.serverErr, ErrSPKIPinMismatch)
	})
}

func TestTLS12PeerIsRefused(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	old := func(cfg *tls.Config) *tls.Config {
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		return cfg
	}
	oldDialer := func(d *MutualDialer) *MutualDialer {
		return &MutualDialer{config: old(d.config.Clone()), cert: d.cert}
	}
	oneSidedClient := func() *tls.Config {
		cfg, err := NewPinnedTLSConfig(server.pin)
		require.NoError(t, err)
		return cfg
	}
	oneSidedServer := func() *tls.Config {
		cfg, err := NewServerTLSConfig(server.cert)
		require.NoError(t, err)
		return cfg
	}
	mutualClient, mutualServer := mutualPair(t, client, server, server.pin, client.pin)

	for name, pair := range map[string]struct {
		client clientSide
		server *tls.Config
	}{
		"one-sided, client refuses": {oneSided{oneSidedClient()}, old(oneSidedServer())},
		"one-sided, server refuses": {oneSided{old(oneSidedClient())}, oneSidedServer()},
		"two-sided, client refuses": {mutualClient, old(mutualServer.Clone())},
		"two-sided, server refuses": {oldDialer(mutualClient), mutualServer},
	} {
		t.Run(name, func(t *testing.T) {
			res := runHandshake(t, pair.client, pair.server)
			require.Error(t, res.clientErr)
			require.ErrorContains(t, res.clientErr, "protocol version")
			require.Error(t, res.serverErr)
		})
	}
}

func TestExporter_EqualOnBothEndsAndDifferentPerSession(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, server.pin, client.pin)

	values := make([][]byte, 0, 2)
	for range 2 {
		res := runHandshake(t, clientCfg, serverCfg)
		require.NoError(t, res.clientErr)
		require.NoError(t, res.serverErr)
		fromClient, err := Exporter(res.client)
		require.NoError(t, err)
		fromServer, err := Exporter(res.server)
		require.NoError(t, err)
		assert.Len(t, fromClient, ExporterSize)
		assert.Equal(t, fromClient, fromServer)
		values = append(values, fromClient)
	}
	assert.NotEqual(t, values[0], values[1])
}

func TestExporter_Unavailable(t *testing.T) {
	_, err := Exporter(tls.ConnectionState{})
	require.ErrorIs(t, err, ErrExporterUnavailable)
	_, err = Exporter(tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS12})
	require.ErrorIs(t, err, ErrExporterUnavailable)
}

func TestMutualConfig_Invalid(t *testing.T) {
	peer, other := newTestPeer(t), newTestPeer(t)
	constructors := map[string]func(*MutualConfig) error{
		"client": func(cfg *MutualConfig) error { _, err := NewMutualDialer(cfg); return err },
		"server": func(cfg *MutualConfig) error { _, err := NewMutualServerTLSConfig(cfg); return err },
	}
	cases := map[string]struct {
		cfg  *MutualConfig
		want error
	}{
		"nil":             {nil, ErrNoPinConfigured},
		"no certificate":  {&MutualConfig{PeerPin: peer.pin}, ErrInvalidCertificate},
		"bad certificate": {&MutualConfig{PeerPin: peer.pin, Certificate: tls.Certificate{Certificate: [][]byte{{1}}}}, ErrInvalidCertificate},
		"no key":          {&MutualConfig{PeerPin: peer.pin, Certificate: tls.Certificate{Certificate: peer.cert.Certificate}}, ErrInvalidCertificate},
		"another key": {&MutualConfig{PeerPin: peer.pin, Certificate: tls.Certificate{
			Certificate: peer.cert.Certificate, PrivateKey: other.cert.PrivateKey}}, ErrInvalidCertificate},
		"no pin":  {&MutualConfig{Certificate: peer.cert}, ErrNoPinConfigured},
		"bad pin": {&MutualConfig{Certificate: peer.cert, PeerPin: "zz"}, ErrInvalidPinFormat},
	}
	for role, build := range constructors {
		for name, tc := range cases {
			t.Run(role+"/"+name, func(t *testing.T) {
				require.ErrorIs(t, build(tc.cfg), tc.want)
			})
		}
	}
	_, err := NewServerTLSConfig(tls.Certificate{})
	require.ErrorIs(t, err, ErrInvalidCertificate)
}

// The groups are copied: a caller that edits its slice afterwards changes no
// configuration already built.
func TestPinnedConfig_CopiesGroups(t *testing.T) {
	groups := []tls.CurveID{tls.CurveP256}
	cfg, err := NewPinnedTLSConfig(newTestPeer(t).pin, groups...)
	require.NoError(t, err)
	groups[0] = tls.CurveP521
	assert.True(t, slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.CurveP256}))
}

// startPinnedServer serves handler over the given TLS configuration.
func startPinnedServer(t *testing.T, cfg *tls.Config, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = tls.NewListener(srv.Listener, cfg)
	srv.Start()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "http://", "https://", 1)
}

func TestClient_TwoSidedFetch(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	_, serverCfg := mutualPair(t, client, server, server.pin, client.pin)
	url := startPinnedServer(t, serverCfg, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bundle"))
	})

	c, err := NewClient(&ClientConfig{ServerURL: url, SPKIPinSHA256: server.pin, Certificate: &client.cert})
	require.NoError(t, err)
	defer c.Close()
	body, err := c.FetchCABundle(t.Context(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "bundle", string(body))
}

func TestClient_ResponseSizeLimit(t *testing.T) {
	server := newTestPeer(t)
	serverCfg, err := NewServerTLSConfig(server.cert)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		size int
		want error
	}{
		"at the limit":   {MaxResponseSize, nil},
		"over the limit": {MaxResponseSize + 1, ErrResponseTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			url := startPinnedServer(t, serverCfg, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(make([]byte, tc.size))
			})
			c, err := NewClient(&ClientConfig{ServerURL: url, SPKIPinSHA256: server.pin})
			require.NoError(t, err)
			defer c.Close()
			body, err := c.FetchCABundle(t.Context(), "", "")
			require.ErrorIs(t, err, tc.want)
			if tc.want == nil {
				assert.Len(t, body, tc.size)
			}
		})
	}
}

func TestClient_ServerErrorCarriesTheMessage(t *testing.T) {
	server := newTestPeer(t)
	serverCfg, err := NewServerTLSConfig(server.cert)
	require.NoError(t, err)
	url := startPinnedServer(t, serverCfg, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the reason", http.StatusBadRequest)
	})
	c, err := NewClient(&ClientConfig{ServerURL: url, SPKIPinSHA256: server.pin})
	require.NoError(t, err)
	defer c.Close()

	_, err = c.FetchCABundle(t.Context(), "", "")
	require.ErrorIs(t, err, ErrFetchFailed)
	var serverErr *ServerError
	require.ErrorAs(t, err, &serverErr)
	assert.Equal(t, http.StatusBadRequest, serverErr.StatusCode)
	assert.Equal(t, "the reason", serverErr.Message)
}
