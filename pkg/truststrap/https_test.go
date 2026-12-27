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

// Every method that fetches over the network refuses an http URL and any
// redirect, and neither the plaintext server nor a destination sees a request.
func TestBootstrappers_RefusePlaintextAndRedirects(t *testing.T) {
	bundle := newTestCertBundle(t)
	var requests atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(bundle.combinedPEM)
	})
	plaintext := httptest.NewServer(count)
	defer plaintext.Close()

	// One server for all methods: its CA is in the TLSA record, its key is
	// pinned, and the direct method has a server of the system trust store.
	var target atomic.Value
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.Load().(string), http.StatusFound)
	})
	secure := newDANETestServer(t, redirect)
	trusted := httptest.NewTLSServer(redirect)
	defer trusted.Close()
	// The HTTPS destinations have the identities of the servers above.
	secureTarget := httptest.NewUnstartedServer(count)
	secureTarget.TLS = secure.server.TLS.Clone()
	secureTarget.StartTLS()
	defer secureTarget.Close()
	trustedTarget := httptest.NewTLSServer(count)
	defer trustedTarget.Close()
	pin := spkiPinForServerCert(t, secure.server)

	methods := map[string]struct {
		secureURL string
		targetURL string
		create    func(url string) (Bootstrapper, error)
	}{
		"direct": {trusted.URL, trustedTarget.URL, func(url string) (Bootstrapper, error) {
			return NewDirectBootstrapper(&DirectConfig{ServerURL: url})
		}},
		"spki": {secure.server.URL, secureTarget.URL, func(url string) (Bootstrapper, error) {
			return NewSPKIBootstrapper(&SPKIConfig{ServerURL: url, SPKIPinSHA256: pin})
		}},
		"dane": {secure.server.URL, secureTarget.URL, func(url string) (Bootstrapper, error) {
			return NewDANEBootstrapper(&DANEConfig{
				ServerURL: url,
				Resolver:  &mockTLSAResolver{records: []*dane.TLSARecord{secure.tlsaRecord()}},
			})
		}},
		"tofu": {secure.server.URL, secureTarget.URL, func(url string) (Bootstrapper, error) {
			return NewTOFUBootstrapper(&TOFUConfig{ServerURL: url, PinStore: NewMemoryPinStore()})
		}},
	}
	for name, method := range methods {
		for from, tc := range map[string]struct {
			url, target string
			want        error
		}{
			"http URL":          {plaintext.URL, "", spkipin.ErrInsecureURL},
			"redirect to http":  {method.secureURL, plaintext.URL, spkipin.ErrRedirect},
			"redirect to https": {method.secureURL, method.targetURL, spkipin.ErrRedirect},
		} {
			t.Run(name+"/"+from, func(t *testing.T) {
				target.Store(tc.target)
				bs, err := method.create(tc.url)
				if err == nil {
					defer bs.Close()
					_, err = bs.FetchCABundle(t.Context(), nil)
				}
				if !errors.Is(err, tc.want) {
					t.Errorf("error = %v, want %v", err, tc.want)
				}
				if n := requests.Swap(0); n != 0 {
					t.Errorf("the other server got %d requests, want 0", n)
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
