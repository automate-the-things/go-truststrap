// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"net"
	"net/http"
	"time"
)

// NewHTTPSClient returns the HTTP client every bootstrap method fetches with. It
// sends over HTTPS only: a request with any other scheme fails with
// ErrInsecureURL before a connection is made. A redirect fails with ErrRedirect,
// and nothing is sent to its destination: a bootstrap server has no reason to
// redirect.
//
// transport carries the connection settings of the method, its TLS
// configuration above all. The client takes it over and completes it: the
// connect and the handshake each get the limit timeout, unless transport has one
// or a dialer of its own. A timeout of zero means no timeout for the request, and
// DefaultConnectTimeout for the connect and the handshake.
//
// A request that fails, a cancelled one included, also ends the connections that
// are still being made for it.
func NewHTTPSClient(transport *http.Transport, timeout time.Duration) *http.Client {
	limit := timeout
	if limit <= 0 {
		limit = DefaultConnectTimeout
	}
	if transport.DialContext == nil {
		transport.DialContext = (&net.Dialer{Timeout: limit}).DialContext
	}
	if transport.TLSHandshakeTimeout == 0 {
		transport.TLSHandshakeTimeout = limit
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     httpsOnlyTransport{Transport: transport},
		CheckRedirect: refuseRedirect,
	}
}

// refuseRedirect ends a request at the first redirect.
func refuseRedirect(*http.Request, []*http.Request) error { return ErrRedirect }

// httpsOnlyTransport refuses every request that would not travel over TLS.
type httpsOnlyTransport struct {
	*http.Transport
}

// RoundTrip sends req, or returns ErrInsecureURL if its URL is not HTTPS.
func (t httpsOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		// A RoundTripper closes the body even when it fails.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrInsecureURL
	}
	resp, err := t.Transport.RoundTrip(req)
	if err != nil {
		// http.Transport goes on with the dial of a request that has ended, for
		// the use of a later one. This cancels the dials nobody waits for.
		t.CloseIdleConnections()
	}
	return resp, err
}
