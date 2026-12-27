// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// Every fetch command refuses an http URL and any redirect, and neither the
// plaintext server nor a destination sees a request. An http URL is refused
// before the DNS lookup.
func TestFetch_RefusesPlaintextAndRedirects(t *testing.T) {
	var requests atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("bundle"))
	})
	plaintext := httptest.NewServer(count)
	defer plaintext.Close()

	var target atomic.Value
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.Load().(string), http.StatusFound)
	})
	// The HTTPS destinations have the identities of the servers that redirect.
	secureTarget := httptest.NewUnstartedServer(count)
	infra := setupTestInfra(t, func(config *tls.Config, server *http.Server) {
		server.Handler = redirect
		secureTarget.TLS = config.Clone()
	})
	defer infra.Close()
	secureTarget.StartTLS()
	defer secureTarget.Close()
	trusted := httptest.NewTLSServer(redirect)
	defer trusted.Close()
	trustedTarget := httptest.NewTLSServer(count)
	defer trustedTarget.Close()

	for name, method := range map[string]struct {
		secureURL string
		targetURL string
		fetch     func(ctx context.Context, url string) error
	}{
		"direct": {trusted.URL, trustedTarget.URL, func(ctx context.Context, url string) error {
			_, err := fetchDirect(ctx, url)
			return err
		}},
		"spki": {infra.httpsURL, secureTarget.URL, func(ctx context.Context, url string) error {
			_, err := fetchSPKI(ctx, url, spkipin.ComputeSPKIPin(infra.cert), "", "")
			return err
		}},
		"dane": {infra.httpsURL, secureTarget.URL, func(ctx context.Context, url string) error {
			_, err := fetchDANE(ctx, url, infra.hostname, infra.port, infra.dnsAddr)
			return err
		}},
		"dane fetch command": {infra.httpsURL, secureTarget.URL, func(_ context.Context, url string) error {
			return runDANEFetchAt(t, infra, url)
		}},
	} {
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
				infra.dnsQueries.Store(0)
				err := method.fetch(t.Context(), tc.url)
				require.Zero(t, requests.Swap(0), "the other server was asked")
				if errors.Is(tc.want, spkipin.ErrInsecureURL) {
					require.Zero(t, infra.dnsQueries.Load(), "the DNS server was asked")
				}
				require.ErrorIs(t, err, ErrFetchFailed)
				require.ErrorIs(t, err, tc.want)
			})
		}
	}
}

// The dane fetch command takes TLS 1.3 from the shared DANE configuration.
func TestDANEFetch_RefusesTLS12(t *testing.T) {
	infra := setupTestInfra(t, func(config *tls.Config, _ *http.Server) {
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	})
	defer infra.Close()

	err := runDANEFetchAt(t, infra, infra.httpsURL)
	require.ErrorIs(t, err, ErrFetchFailed)
	require.ErrorContains(t, err, "protocol version")
}

// runDANEFetchAt runs the standalone dane fetch command against url, with the
// TLSA records of infra.
func runDANEFetchAt(t *testing.T, infra *testInfra, url string) error {
	t.Helper()
	for flag, value := range map[string]string{
		"hostname":   infra.hostname,
		"port":       strconv.Itoa(int(infra.port)),
		"dns-server": infra.dnsAddr,
		"server-url": url,
	} {
		require.NoError(t, daneFetchCmd.Flags().Set(flag, value))
	}
	return runDANEFetch(daneFetchCmd, nil)
}
