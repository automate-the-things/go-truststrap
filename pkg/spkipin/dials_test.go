// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"crypto"
	"crypto/tls"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stalledPeer accepts one connection, reads the start of the client's first
// message and answers nothing.
type stalledPeer struct {
	url      string
	accepted chan net.Conn
}

func newStalledPeer(t *testing.T) *stalledPeer {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	p := &stalledPeer{url: "https://" + listener.Addr().String(), accepted: make(chan net.Conn, 1)}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = io.ReadFull(conn, make([]byte, 1))
		p.accepted <- conn
	}()
	return p
}

// requireClosed waits until the client has closed the connection.
func (p *stalledPeer) requireClosed(t *testing.T) {
	t.Helper()
	select {
	case conn := <-p.accepted:
		defer conn.Close()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err := io.Copy(io.Discard, conn)
		require.NoError(t, err, "the client left the connection open")
	case <-time.After(5 * time.Second):
		t.Fatal("the client did not connect")
	}
}

// trackedSigner is a key that can be released. It counts its signatures and,
// with hold set, blocks in each until hold is closed.
type trackedSigner struct {
	crypto.Signer
	started  chan struct{}
	hold     chan struct{}
	inUse    atomic.Int32
	released atomic.Bool
	misused  atomic.Bool
}

func (s *trackedSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.inUse.Add(1)
	defer s.inUse.Add(-1)
	if s.hold != nil {
		s.started <- struct{}{}
		<-s.hold
	}
	if s.released.Load() {
		s.misused.Store(true)
	}
	return s.Signer.Sign(random, digest, opts)
}

func (s *trackedSigner) release(t *testing.T) {
	t.Helper()
	assert.Zero(t, s.inUse.Load(), "the key is released while it signs")
	s.released.Store(true)
}

func newTrackedPeer(t *testing.T) (testPeer, *trackedSigner) {
	t.Helper()
	peer := newTestPeer(t)
	signer := &trackedSigner{Signer: peer.cert.PrivateKey.(crypto.Signer)}
	peer.cert.PrivateKey = signer
	return peer, signer
}

// requireNoGoroutine fails if a goroutine that runs one of the functions stays.
func requireNoGoroutine(t *testing.T, functions ...string) {
	t.Helper()
	var stacks string
	require.Eventually(t, func() bool {
		buf := make([]byte, 1<<20)
		stacks = string(buf[:runtime.Stack(buf, true)])
		for _, function := range functions {
			if strings.Contains(stacks, function) {
				return false
			}
		}
		return true
	}, 5*time.Second, 5*time.Millisecond, "a goroutine is left")
}

// Close ends the handshake of a fetch that ended before ConnectTimeout.
func TestClient_CloseEndsAStalledTwoSidedHandshake(t *testing.T) {
	peer := newStalledPeer(t)
	client, signer := newTrackedPeer(t)
	c, err := NewClient(&ClientConfig{ServerURL: peer.url, SPKIPinSHA256: newTestPeer(t).pin,
		ConnectTimeout: time.Hour, Certificate: &client.cert})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c.FetchCABundle(ctx, "", "")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, c.Close())
	signer.release(t)
	assert.Less(t, time.Since(start), 5*time.Second)

	requireNoGoroutine(t, "spkipin.(*MutualDialer)", "net/http.(*Transport)", "net/http.(*persistConn)")
	peer.requireClosed(t)
	assert.False(t, signer.misused.Load())

	late, cancelLate := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelLate()
	_, err = c.FetchCABundle(late, "", "")
	require.ErrorIs(t, err, net.ErrClosed)
	require.NoError(t, c.Close(), "a second Close does nothing")
}

// Close waits for a signature that is being made, because it cannot stop one.
func TestClient_CloseWaitsForTheSigner(t *testing.T) {
	server := newTestPeer(t)
	client, signer := newTrackedPeer(t)
	signer.started, signer.hold = make(chan struct{}, 1), make(chan struct{})
	serverCfg, err := NewMutualServerTLSConfig(&MutualConfig{Certificate: server.cert, PeerPin: client.pin})
	require.NoError(t, err)
	url := startPinnedServer(t, serverCfg, nil)
	c, err := NewClient(&ClientConfig{ServerURL: url, SPKIPinSHA256: server.pin, Certificate: &client.cert})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	fetched := make(chan error, 1)
	go func() { _, err := c.FetchCABundle(ctx, "", ""); fetched <- err }()
	<-signer.started
	cancel()
	require.ErrorIs(t, <-fetched, context.Canceled)

	closed := make(chan struct{})
	go func() { defer close(closed); _ = c.Close() }()
	select {
	case <-closed:
		t.Error("Close returned while the key was in use")
	case <-time.After(50 * time.Millisecond):
	}
	close(signer.hold)
	<-closed
	signer.release(t)
	assert.False(t, signer.misused.Load())
}

// ConnectTimeout ends the handshake in both forms, without Close.
func TestClient_ConnectTimeoutEndsAStalledHandshake(t *testing.T) {
	own := newTestPeer(t)
	for name, cert := range map[string]*tls.Certificate{"one-sided": nil, "two-sided": &own.cert} {
		t.Run(name, func(t *testing.T) {
			peer := newStalledPeer(t)
			c, err := NewClient(&ClientConfig{ServerURL: peer.url, SPKIPinSHA256: own.pin,
				ConnectTimeout: 100 * time.Millisecond, Certificate: cert})
			require.NoError(t, err)

			_, err = c.FetchCABundle(t.Context(), "", "")
			require.ErrorIs(t, err, ErrFetchFailed)
			peer.requireClosed(t)
			requireNoGoroutine(t, "net/http.(*Transport)", "net/http.(*persistConn)")
			require.NoError(t, c.Close())
		})
	}
}
