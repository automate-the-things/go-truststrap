// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

// Package spkipin provides SPKI pin computation and verification for TLS
// certificate pinning. A pin is the hash of a peer's Subject Public Key Info,
// checked inside a TLS 1.3 handshake against the key the peer proves. It states
// its hash, and one that states none is under SHA-256. In the one-sided form the
// client pins the server; in the two-sided form each side pins the other.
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

	// ErrFetchFailed is returned when the CA bundle fetch request fails.
	ErrFetchFailed = errors.New("spkipin: CA bundle fetch failed")

	// ErrInvalidPinFormat is returned when the SPKI pin is not valid hex or wrong length.
	ErrInvalidPinFormat = errors.New("spkipin: invalid pin format")

	// ErrUnknownHash is returned when a hash name is not one of Hashes.
	ErrUnknownHash = errors.New("spkipin: unknown pin hash")

	// ErrHashNotAllowed is returned when a pin is under a hash outside the
	// caller's list.
	ErrHashNotAllowed = errors.New("spkipin: pin hash not allowed")

	// ErrAmbiguousPin is returned when a configuration sets both of its pin
	// fields.
	ErrAmbiguousPin = errors.New("spkipin: set SPKIPin or SPKIPinSHA256, not both")

	// ErrEmptyResponse is returned when the server returns an empty response body.
	ErrEmptyResponse = errors.New("spkipin: empty response")

	// ErrResponseTooLarge is returned when a response body is over MaxResponseSize.
	ErrResponseTooLarge = errors.New("spkipin: response is over the size limit")

	// ErrInvalidCertificate is returned when a side's own certificate or key
	// cannot be used in a handshake.
	ErrInvalidCertificate = errors.New("spkipin: invalid certificate")

	// ErrExporterUnavailable is returned when a session has no exporter value.
	ErrExporterUnavailable = errors.New("spkipin: exporter value unavailable")
)

// PinMismatchError is returned when the key a peer proved is not the pinned
// one. It wraps ErrSPKIPinMismatch.
// UnknownHashError is returned for a hash name that is not one of Hashes. It
// wraps ErrUnknownHash.
type UnknownHashError struct {
	// Hash is the name as it was given.
	Hash string
}

// Error names the hash and the known ones.
func (e *UnknownHashError) Error() string {
	return fmt.Sprintf("%v %q: known are %q", ErrUnknownHash, e.Hash, Hashes())
}

// Unwrap returns ErrUnknownHash.
func (e *UnknownHashError) Unwrap() error {
	return ErrUnknownHash
}

// HashNotAllowedError is returned for a pin under a known hash that the
// caller's list does not hold. It wraps ErrHashNotAllowed.
type HashNotAllowedError struct {
	// Hash is the hash of the pin.
	Hash Hash

	// Allowed is the caller's list.
	Allowed []Hash
}

// Error names the hash and the allowed ones.
func (e *HashNotAllowedError) Error() string {
	return fmt.Sprintf("%v: %s, allowed are %q", ErrHashNotAllowed, e.Hash, e.Allowed)
}

// Unwrap returns ErrHashNotAllowed.
func (e *HashNotAllowedError) Unwrap() error {
	return ErrHashNotAllowed
}

// PinFormatError is returned for a digest that is not hex or does not have the
// length its hash gives. It wraps ErrInvalidPinFormat.
type PinFormatError struct {
	// Hash is the hash the pin states, or DefaultHash if it states none.
	Hash Hash

	// Expected is the number of hex characters of a digest under Hash.
	Expected int

	// Digest is the digest as it was given.
	Digest string
}

// Error names the hash, the expected length and the digest.
func (e *PinFormatError) Error() string {
	return fmt.Sprintf("%v: expected %d hex chars for %s, got %q (%d chars)",
		ErrInvalidPinFormat, e.Expected, e.Hash, e.Digest, len(e.Digest))
}

// Unwrap returns ErrInvalidPinFormat.
func (e *PinFormatError) Unwrap() error {
	return ErrInvalidPinFormat
}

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
