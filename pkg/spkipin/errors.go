// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package spkipin provides SPKI pin computation and verification for TLS
// certificate pinning. A pin is the SHA-256 hash of a peer's Subject Public Key
// Info, checked inside a TLS 1.3 handshake against the key the peer proves. In
// the one-sided form the client pins the server; in the two-sided form each side
// pins the other.
package spkipin

import (
	"errors"
	"fmt"
)

var (
	// ErrSPKIPinMismatch is returned when the peer's key is not the expected SPKI pin.
	ErrSPKIPinMismatch = errors.New("spkipin: SPKI pin mismatch")

	// ErrNoPinConfigured is returned when the SPKI pin is empty or not provided.
	ErrNoPinConfigured = errors.New("spkipin: no SPKI pin configured")

	// ErrNoCertificates is returned when no certificates are presented during TLS verification.
	ErrNoCertificates = errors.New("spkipin: no certificates presented")

	// ErrClientCertificateNotRequested is returned to a client of the two-sided
	// form when the server did not ask for its certificate.
	ErrClientCertificateNotRequested = errors.New("spkipin: the server did not ask for the client certificate")

	// ErrFetchFailed is returned when the CA bundle fetch request fails.
	ErrFetchFailed = errors.New("spkipin: CA bundle fetch failed")

	// ErrInvalidPinFormat is returned when the SPKI pin is not valid hex or wrong length.
	ErrInvalidPinFormat = errors.New("spkipin: invalid pin format")

	// ErrEmptyResponse is returned when the server returns an empty response body.
	ErrEmptyResponse = errors.New("spkipin: empty response")

	// ErrResponseTooLarge is returned when a response body is over MaxResponseSize.
	ErrResponseTooLarge = errors.New("spkipin: response is over the size limit")

	// ErrInsecureURL is returned when a request is not for an https URL. Nothing
	// is sent.
	ErrInsecureURL = errors.New("spkipin: refusing to fetch over anything but HTTPS")

	// ErrRedirect is returned when the server answers with a redirect. Nothing is
	// sent to its destination.
	ErrRedirect = errors.New("spkipin: refusing to follow a redirect")

	// ErrInvalidCertificate is returned when a side's own certificate or key
	// cannot be used in a handshake.
	ErrInvalidCertificate = errors.New("spkipin: invalid certificate")

	// ErrExporterUnavailable is returned when a session has no exporter value.
	ErrExporterUnavailable = errors.New("spkipin: exporter value unavailable")
)

// PinMismatchError is returned when the key a peer proved is not the pinned
// one. It wraps ErrSPKIPinMismatch.
type PinMismatchError struct {
	// Expected is the configured pin.
	Expected string

	// Actual is the pin of the key the peer presented.
	Actual string
}

// Error names both pins.
func (e *PinMismatchError) Error() string {
	return fmt.Sprintf("%v: expected %s, got %s", ErrSPKIPinMismatch, e.Expected, e.Actual)
}

// Unwrap returns ErrSPKIPinMismatch.
func (e *PinMismatchError) Unwrap() error {
	return ErrSPKIPinMismatch
}
