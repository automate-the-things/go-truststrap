// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststrap

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/dane"
)

// A peer that accepts the connection and never answers the ClientHello holds
// neither the fetch nor its connection, and Close is not needed for that.
func TestBootstrappers_EndAStalledHandshake(t *testing.T) {
	record := newDANETestServer(t, nil).tlsaRecord()
	pin := spkiPinForServerCert(t, newDANETestServer(t, nil).server)

	for name, create := range map[string]func(url string, timeout time.Duration) (Bootstrapper, error){
		"direct": func(url string, timeout time.Duration) (Bootstrapper, error) {
			return NewDirectBootstrapper(&DirectConfig{ServerURL: url, ConnectTimeout: timeout})
		},
		"spki": func(url string, timeout time.Duration) (Bootstrapper, error) {
			return NewSPKIBootstrapper(&SPKIConfig{ServerURL: url, SPKIPinSHA256: pin, ConnectTimeout: timeout})
		},
		"dane": func(url string, timeout time.Duration) (Bootstrapper, error) {
			return NewDANEBootstrapper(&DANEConfig{ServerURL: url, ConnectTimeout: timeout,
				Resolver: &mockTLSAResolver{records: []*dane.TLSARecord{record}}})
		},
		"tofu": func(url string, timeout time.Duration) (Bootstrapper, error) {
			return NewTOFUBootstrapper(&TOFUConfig{ServerURL: url, PinStore: NewMemoryPinStore(), ConnectTimeout: timeout})
		},
	} {
		for end, limits := range map[string]struct{ context, connect time.Duration }{
			"timeout": {time.Hour, 100 * time.Millisecond},
			"context": {100 * time.Millisecond, time.Hour},
		} {
			t.Run(name+"/"+end, func(t *testing.T) {
				url, closed := stalledPeer(t)
				bs, err := create(url, limits.connect)
				if err != nil {
					t.Fatalf("creating the bootstrapper: %v", err)
				}
				defer bs.Close()
				ctx, cancel := context.WithTimeout(t.Context(), limits.context)
				defer cancel()

				if _, err := bs.FetchCABundle(ctx, nil); err == nil {
					t.Error("FetchCABundle() succeeded")
				}
				select {
				case err := <-closed:
					if err != nil {
						t.Errorf("the connection is still open: %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Error("the client did not connect")
				}
			})
		}
	}
}

// stalledPeer accepts one connection and answers nothing. The channel gets nil
// when the client closes the connection, or an error when it leaves it open.
func stalledPeer(t *testing.T) (string, <-chan error) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	closed := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.Copy(io.Discard, conn)
		closed <- err
	}()
	return "https://" + listener.Addr().String(), closed
}
