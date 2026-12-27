// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:debug x509usefallbackroots=1

package truststrap

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
)

// The direct method verifies the server against the system trust store. For the
// tests of this package that store is the certificate of httptest's TLS servers
// and nothing else, so their fetches run through the real verification.
func init() {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	x509.SetFallbackRoots(roots)
}
