// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"net"
	"sync"
	"time"
)

// dialFunc has the form of http.Transport.DialTLSContext.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ownedDials ties the dials of an HTTP transport to the client that owns it.
// The transport runs a dial apart from the request that asked for it, so a
// request that ends early leaves its dial and handshake running. The owner
// needs them to end: they use its private key.
type ownedDials struct {
	dial dialFunc
	// timeout bounds each dial with its handshake. Zero or less means no bound.
	timeout time.Duration

	// ctx ends every dial when the owner closes.
	ctx    context.Context
	cancel context.CancelFunc

	// mu orders each running.Add before the Wait of close.
	mu      sync.Mutex
	closed  bool
	running sync.WaitGroup
}

func newOwnedDials(dial dialFunc, timeout time.Duration) *ownedDials {
	ctx, cancel := context.WithCancel(context.Background())
	return &ownedDials{dial: dial, timeout: timeout, ctx: ctx, cancel: cancel}
}

// DialContext dials within the timeout and until close. After close it fails
// with net.ErrClosed and does not connect.
func (d *ownedDials) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	d.running.Add(1)
	d.mu.Unlock()
	defer d.running.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if d.timeout > 0 {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, d.timeout)
		defer cancelTimeout()
	}
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	return d.dial(ctx, network, addr)
}

// close cancels every running dial and waits until all have returned. No dial
// starts after it.
func (d *ownedDials) close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.cancel()
	d.running.Wait()
}
