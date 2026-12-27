// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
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
// configuration above all. A timeout of zero means no timeout.
func NewHTTPSClient(transport *http.Transport, timeout time.Duration) *http.Client {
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
	return t.Transport.RoundTrip(req)
}
