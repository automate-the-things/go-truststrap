// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// pinSize is the length in bytes of a pin. It and hashSPKI are the only places
// that know which hash a pin is made with.
const pinSize = sha256.Size

// hashSPKI hashes a DER-encoded SubjectPublicKeyInfo into a pin.
func hashSPKI(spki []byte) []byte {
	hash := sha256.Sum256(spki)
	return hash[:]
}

// ComputeSPKIPin computes the SHA-256 hash of a certificate's SubjectPublicKeyInfo (SPKI).
// Returns the hex-encoded hash string.
func ComputeSPKIPin(cert *x509.Certificate) string {
	return hex.EncodeToString(hashSPKI(cert.RawSubjectPublicKeyInfo))
}

// parsePin returns pin in the lower-case form ComputeSPKIPin produces, or an
// error if it is empty or not a pin.
func parsePin(pin string) (string, error) {
	if pin == "" {
		return "", ErrNoPinConfigured
	}
	raw, err := hex.DecodeString(pin)
	if err != nil || len(raw) != pinSize {
		return "", fmt.Errorf("%w: expected %d hex chars, got %q",
			ErrInvalidPinFormat, hex.EncodedLen(pinSize), pin)
	}
	return strings.ToLower(pin), nil
}

// VerifySPKIPin verifies that the end-entity certificate, certs[0], carries the
// key that expectedPin names. It returns nil on a match and a *PinMismatchError,
// which wraps ErrSPKIPinMismatch, otherwise.
//
// The end-entity certificate's key is the only one the peer proves possession
// of in a TLS handshake, so the other certificates are not looked at.
func VerifySPKIPin(certs []*x509.Certificate, expectedPin string) error {
	if expectedPin == "" {
		return ErrNoPinConfigured
	}
	if len(certs) == 0 || certs[0] == nil {
		return ErrNoCertificates
	}
	expected := strings.ToLower(expectedPin)
	if actual := ComputeSPKIPin(certs[0]); actual != expected {
		return &PinMismatchError{Expected: expected, Actual: actual}
	}
	return nil
}

// NewPinnedTLSConfig creates the client configuration of the one-sided form: it
// verifies the server's key against the SPKI pin instead of using the system
// certificate store, and presents no certificate of its own.
//
// This is used for bootstrap scenarios where the CA certificate is not yet
// available (chicken-and-egg problem). The pin is distributed out-of-band
// and provides cryptographic assurance that we are connecting to the right server.
//
// groups are the key-exchange groups to offer. With none, the standard
// library's default applies, which puts hybrid post-quantum groups first.
func NewPinnedTLSConfig(expectedPin string, groups ...tls.CurveID) (*tls.Config, error) {
	return newPinnedConfig(expectedPin, groups)
}

// newPinnedConfig is the configuration every pinned peer starts from, client or
// server. It accepts TLS 1.3 only.
//
// It uses the same custom-verifier pattern as the DANE and TOFU strategies:
// InsecureSkipVerify disables WebPKI verification only, VerifyConnection is the
// sole verifier, and session tickets are disabled so every connection performs
// a full handshake through it. VerifyPeerCertificate alone is not enough: it is
// skipped on a resumed session.
func newPinnedConfig(peerPin string, groups []tls.CurveID) (*tls.Config, error) {
	pin, err := parsePin(peerPin)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       slices.Clone(groups),
		InsecureSkipVerify:     true, //nolint:gosec // custom-verifier pattern: VerifyConnection below performs SPKI pin validation
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return VerifySPKIPin(cs.PeerCertificates, pin)
		},
	}, nil
}
