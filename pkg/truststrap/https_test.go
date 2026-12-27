// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststrap

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// countingResolver counts the TLSA lookups.
type countingResolver struct {
	TLSAResolver
	calls atomic.Int32
}

func (r *countingResolver) LookupTLSA(ctx context.Context, hostname string, port uint16) ([]*dane.TLSARecord, error) {
	r.calls.Add(1)
	return r.TLSAResolver.LookupTLSA(ctx, hostname, port)
}

// Every method that fetches over the network refuses an http URL and any
// redirect, and neither the plaintext server nor a destination sees a request.
// An http URL is refused before the DNS lookup.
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
	resolver := &countingResolver{TLSAResolver: &mockTLSAResolver{records: []*dane.TLSARecord{secure.tlsaRecord()}}}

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
			return NewDANEBootstrapper(&DANEConfig{ServerURL: url, Resolver: resolver})
		}},
		"dane without DNS": {secure.server.URL, secureTarget.URL, func(url string) (Bootstrapper, error) {
			cfg := &DANEConfig{ServerURL: url, Resolver: resolver}
			if url == plaintext.URL {
				cfg.Resolver = nil
			}
			return NewDANEBootstrapper(cfg)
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
				if n := resolver.calls.Swap(0); n != 0 && errors.Is(tc.want, spkipin.ErrInsecureURL) {
					t.Errorf("the resolver got %d calls, want 0", n)
				}
			})
		}
	}
}

// A server URL that no request can be sent to costs no DNS lookup.
func TestDANEBootstrapper_ChecksTheURLBeforeTheLookup(t *testing.T) {
	for _, url := range []string{"http://kms.example.com", "kms.example.com:8443", "//kms.example.com", "https://", "https:///x", "https://:8443", "https://kms.example.com:8443 "} {
		resolver := &countingResolver{TLSAResolver: &mockTLSAResolver{err: errors.New("no DNS")}}
		bs, err := NewDANEBootstrapper(&DANEConfig{ServerURL: url, Hostname: "kms.example.com", Port: 8443, Resolver: resolver})
		if err != nil {
			t.Fatalf("NewDANEBootstrapper(%q) error = %v", url, err)
		}
		if _, err = bs.FetchCABundle(t.Context(), nil); !errors.Is(err, ErrFetchFailed) {
			t.Errorf("%q: error = %v, want %v", url, err, ErrFetchFailed)
		}
		if n := resolver.calls.Load(); n != 0 {
			t.Errorf("%q: the resolver got %d calls, want 0", url, n)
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
