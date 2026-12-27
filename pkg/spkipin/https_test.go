// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// plaintextServer serves a bundle over HTTP and counts the requests it gets.
func plaintextServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("bundle"))
	}))
	t.Cleanup(server.Close)
	return server.URL, &requests
}

func TestClient_SendsNothingOverPlaintext(t *testing.T) {
	plaintext, requests := plaintextServer(t)
	secure, pin := startTestTLSServer(t, http.RedirectHandler(plaintext, http.StatusTemporaryRedirect))
	peer := newTestPeer(t)

	for name, cfg := range map[string]ClientConfig{
		"http URL":              {ServerURL: plaintext},
		"http URL, two-sided":   {ServerURL: plaintext, Certificate: &peer.cert},
		"upper-case http URL":   {ServerURL: strings.Replace(plaintext, "http", "HTTP", 1)},
		"redirect from https":   {ServerURL: secure.URL},
		"URL without a scheme":  {ServerURL: strings.TrimPrefix(plaintext, "http:")},
		"scheme of another use": {ServerURL: strings.Replace(plaintext, "http", "ftp", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.SPKIPinSHA256 = pin
			client, err := NewClient(&cfg)
			require.NoError(t, err)
			defer client.Close()

			_, err = client.FetchCABundle(t.Context(), "", "")
			require.ErrorIs(t, err, ErrFetchFailed)
			require.ErrorIs(t, err, ErrInsecureURL)
			require.Zero(t, requests.Load(), "the plaintext server was asked")
		})
	}
}

// A redirect that stays on HTTPS is followed.
func TestClient_FollowsHTTPSRedirect(t *testing.T) {
	server, pin := startTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/moved" {
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte("bundle"))
	}))
	client, err := NewClient(&ClientConfig{ServerURL: server.URL, SPKIPinSHA256: pin})
	require.NoError(t, err)
	defer client.Close()

	bundle, err := client.FetchCABundle(t.Context(), "", "")
	require.NoError(t, err)
	require.Equal(t, "bundle", string(bundle))
}

// closeRecorder is a request body that records its Close.
type closeRecorder struct {
	*strings.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestNewHTTPSClient_ClosesTheBodyItRefuses(t *testing.T) {
	plaintext, requests := plaintextServer(t)
	body := &closeRecorder{Reader: strings.NewReader("secret")}

	_, err := NewHTTPSClient(&http.Transport{}, time.Second).Post(plaintext, "text/plain", body) //nolint:bodyclose // there is no response
	require.ErrorIs(t, err, ErrInsecureURL)
	require.True(t, body.closed)
	require.Zero(t, requests.Load())
}
