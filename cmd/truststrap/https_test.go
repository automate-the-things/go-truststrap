// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// Every fetch command refuses an http URL and a redirect to one, and the
// plaintext server never sees a request.
func TestFetch_SendsNothingOverPlaintext(t *testing.T) {
	var requests atomic.Int32
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("bundle"))
	}))
	defer plaintext.Close()

	toPlaintext := http.RedirectHandler(plaintext.URL, http.StatusFound)
	infra := setupTestInfra(t, func(_ *tls.Config, server *http.Server) { server.Handler = toPlaintext })
	defer infra.Close()
	trusted := httptest.NewTLSServer(toPlaintext)
	defer trusted.Close()

	for name, method := range map[string]struct {
		secureURL string
		fetch     func(ctx context.Context, url string) error
	}{
		"direct": {trusted.URL, func(ctx context.Context, url string) error {
			_, err := fetchDirect(ctx, url)
			return err
		}},
		"spki": {infra.httpsURL, func(ctx context.Context, url string) error {
			_, err := fetchSPKI(ctx, url, spkipin.ComputeSPKIPin(infra.cert), "", "")
			return err
		}},
		"dane": {infra.httpsURL, func(ctx context.Context, url string) error {
			_, err := fetchDANE(ctx, url, infra.hostname, infra.port, infra.dnsAddr)
			return err
		}},
		"dane fetch command": {infra.httpsURL, func(_ context.Context, url string) error {
			return runDANEFetchAt(t, infra, url)
		}},
	} {
		for from, url := range map[string]string{
			"http URL":            plaintext.URL,
			"redirect from https": method.secureURL,
		} {
			t.Run(name+"/"+from, func(t *testing.T) {
				err := method.fetch(t.Context(), url)
				require.ErrorIs(t, err, ErrFetchFailed)
				require.ErrorIs(t, err, spkipin.ErrInsecureURL)
				require.Zero(t, requests.Load(), "the plaintext server was asked")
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
