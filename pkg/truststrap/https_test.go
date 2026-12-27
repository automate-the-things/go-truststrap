// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststrap

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// Every method that fetches over the network refuses an http URL and a redirect
// to one, and the plaintext server never sees a request.
func TestBootstrappers_SendNothingOverPlaintext(t *testing.T) {
	bundle := newTestCertBundle(t)
	var requests atomic.Int32
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(bundle.combinedPEM)
	}))
	defer plaintext.Close()

	// One server for all methods: its CA is in the TLSA record, its key is
	// pinned, and the direct method has a server of the system trust store.
	toPlaintext := http.RedirectHandler(plaintext.URL, http.StatusFound)
	secure := newDANETestServer(t, toPlaintext)
	trusted := httptest.NewTLSServer(toPlaintext)
	defer trusted.Close()
	pin := spkiPinForServerCert(t, secure.server)

	methods := map[string]struct {
		secureURL string
		create    func(url string) (Bootstrapper, error)
	}{
		"direct": {trusted.URL, func(url string) (Bootstrapper, error) {
			return NewDirectBootstrapper(&DirectConfig{ServerURL: url})
		}},
		"spki": {secure.server.URL, func(url string) (Bootstrapper, error) {
			return NewSPKIBootstrapper(&SPKIConfig{ServerURL: url, SPKIPinSHA256: pin})
		}},
		"dane": {secure.server.URL, func(url string) (Bootstrapper, error) {
			return NewDANEBootstrapper(&DANEConfig{
				ServerURL: url,
				Resolver:  &mockTLSAResolver{records: []*dane.TLSARecord{secure.tlsaRecord()}},
			})
		}},
		"tofu": {secure.server.URL, func(url string) (Bootstrapper, error) {
			return NewTOFUBootstrapper(&TOFUConfig{ServerURL: url, PinStore: NewMemoryPinStore()})
		}},
	}
	for name, method := range methods {
		for from, url := range map[string]string{
			"http URL":            plaintext.URL,
			"redirect from https": method.secureURL,
		} {
			t.Run(name+"/"+from, func(t *testing.T) {
				bs, err := method.create(url)
				if err == nil {
					defer bs.Close()
					_, err = bs.FetchCABundle(t.Context(), nil)
				}
				if !errors.Is(err, spkipin.ErrInsecureURL) {
					t.Errorf("error = %v, want %v", err, spkipin.ErrInsecureURL)
				}
				if n := requests.Load(); n != 0 {
					t.Errorf("the plaintext server got %d requests, want 0", n)
				}
			})
		}
	}
}

// A server outside the system trust store is refused by the direct method.
func TestDirectBootstrapper_FetchCABundle_UntrustedServer(t *testing.T) {
	server := newDANETestServer(t, http.NotFoundHandler())
	bs, err := NewDirectBootstrapper(&DirectConfig{ServerURL: server.server.URL})
	if err != nil {
		t.Fatalf("NewDirectBootstrapper() error = %v", err)
	}
	defer bs.Close()

	_, err = bs.FetchCABundle(t.Context(), nil)
	var serverErr *spkipin.ServerError
	if !errors.Is(err, ErrDirectFetchFailed) || errors.As(err, &serverErr) {
		t.Errorf("FetchCABundle() error = %v, want a refused handshake", err)
	}
}
