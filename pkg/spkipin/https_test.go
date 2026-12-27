// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	_, pin := startTestTLSServer(t, http.NotFoundHandler())
	peer := newTestPeer(t)

	for name, cfg := range map[string]ClientConfig{
		"http URL":              {ServerURL: plaintext},
		"http URL, two-sided":   {ServerURL: plaintext, Certificate: &peer.cert},
		"upper-case http URL":   {ServerURL: strings.Replace(plaintext, "http", "HTTP", 1)},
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

// A redirect is refused in both forms, and its destination never sees a request,
// although it has the pinned key where it speaks TLS.
func TestClient_RefusesRedirects(t *testing.T) {
	peer := newTestPeer(t)
	statuses := []int{
		http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	}
	// start runs a TLS server that asks for a client certificate.
	start := func(t *testing.T, handler http.HandlerFunc) (string, string) {
		t.Helper()
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server.URL, ComputeSPKIPin(server.Certificate())
	}

	for form, certificate := range map[string]*tls.Certificate{"one-sided": nil, "two-sided": &peer.cert} {
		for _, destination := range []string{"http", "https", "same server"} {
			for _, status := range statuses {
				t.Run(fmt.Sprintf("%s/%s/%d", form, destination, status), func(t *testing.T) {
					plaintext, requests := plaintextServer(t)
					secure, _ := start(t, func(w http.ResponseWriter, _ *http.Request) {
						requests.Add(1)
						_, _ = w.Write([]byte("bundle"))
					})
					target := map[string]string{"http": plaintext, "https": secure, "same server": ""}[destination]
					var asked atomic.Int32
					url, pin := start(t, func(w http.ResponseWriter, r *http.Request) {
						if asked.Add(1) > 1 {
							_, _ = w.Write([]byte("bundle"))
							return
						}
						http.Redirect(w, r, target+"/moved", status)
					})

					client, err := NewClient(&ClientConfig{ServerURL: url, SPKIPinSHA256: pin, Certificate: certificate})
					require.NoError(t, err)
					defer client.Close()

					_, err = client.FetchCABundle(t.Context(), "", "")
					require.ErrorIs(t, err, ErrFetchFailed)
					require.ErrorIs(t, err, ErrRedirect)
					require.Zero(t, requests.Load(), "the destination was asked")
					require.EqualValues(t, 1, asked.Load(), "the server was asked again")
				})
			}
		}
	}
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

// A request that ends takes its connection with it, wherever the other side
// stopped answering, although the client's own limits are far away.
func TestNewHTTPSClient_EndsAConnectionInProgress(t *testing.T) {
	for name, proxied := range map[string]bool{"stalled handshake": false, "stalled proxy": true} {
		t.Run(name, func(t *testing.T) {
			peer := newStalledPeer(t)
			transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
			if proxied {
				proxy, err := url.Parse(strings.Replace(peer.url, "https", "http", 1))
				require.NoError(t, err)
				transport.Proxy = http.ProxyURL(proxy)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, peer.url, nil)
			require.NoError(t, err)

			_, err = NewHTTPSClient(transport, time.Hour).Do(req) //nolint:bodyclose // there is no response
			require.ErrorIs(t, err, context.DeadlineExceeded)
			peer.requireClosed(t)
			requireNoGoroutine(t, "net/http.(*Transport)", "net/http.(*persistConn)")
		})
	}
}

// The handshake limit holds without help from the request or its context.
func TestNewHTTPSClient_LimitsTheHandshake(t *testing.T) {
	peer := newStalledPeer(t)
	transport := &http.Transport{TLSHandshakeTimeout: 100 * time.Millisecond}
	_, err := NewHTTPSClient(transport, 0).Get(peer.url) //nolint:bodyclose // there is no response
	require.ErrorContains(t, err, "TLS handshake timeout")
	peer.requireClosed(t)

	for name, tc := range map[string]struct {
		timeout, want time.Duration
	}{
		"the timeout of the request": {time.Minute, time.Minute},
		"no timeout":                 {0, DefaultConnectTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			transport := &http.Transport{}
			NewHTTPSClient(transport, tc.timeout)
			require.Equal(t, tc.want, transport.TLSHandshakeTimeout)
			require.NotNil(t, transport.DialContext, "the connect has no limit")
		})
	}
}
