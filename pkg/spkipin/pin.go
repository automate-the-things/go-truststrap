// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package spkipin

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"
)

// Hash names the hash of a pin. The names are the canonical ones of go-xkms's
// cryptographic agility contract. They are matched exactly, case included.
type Hash string

// The hashes a pin may be made with.
const (
	SHA256 Hash = "SHA-256"
	SHA384 Hash = "SHA-384"
	SHA512 Hash = "SHA-512"

	// DefaultHash is the hash of a pin that states none.
	DefaultHash = SHA256
)

// hashTable is the one list of the hashes a pin may be made with.
var hashTable = []struct {
	name Hash
	size int
	sum  func([]byte) []byte
}{
	{SHA256, sha256.Size, func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }},
	{SHA384, sha512.Size384, func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
	{SHA512, sha512.Size, func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }},
}

// hashSeparator stands between the hash name and the digest of a pin.
const hashSeparator = ":"

// Hashes returns the hashes a pin may be made with.
func Hashes() []Hash {
	names := make([]Hash, len(hashTable))
	for i, h := range hashTable {
		names[i] = h.name
	}
	return names
}

// ParseHash returns the hash with this name, or an *UnknownHashError.
func ParseHash(name string) (Hash, error) {
	if _, err := hashIndex(Hash(name)); err != nil {
		return "", err
	}
	return Hash(name), nil
}

// hashIndex returns the place of h in hashTable, or an *UnknownHashError.
func hashIndex(h Hash) (int, error) {
	for i := range hashTable {
		if hashTable[i].name == h {
			return i, nil
		}
	}
	return 0, &UnknownHashError{Hash: string(h)}
}

// CheckHash returns nil when hash is in allowed, and a *HashNotAllowedError
// when it is not. An empty list allows every hash of Hashes. A name that is not
// one of those, as hash or in the list, is an *UnknownHashError.
func CheckHash(hash Hash, allowed ...Hash) error {
	if _, err := hashIndex(hash); err != nil {
		return err
	}
	for _, h := range allowed {
		if _, err := hashIndex(h); err != nil {
			return err
		}
	}
	if len(allowed) > 0 && !slices.Contains(allowed, hash) {
		return &HashNotAllowedError{Hash: hash, Allowed: slices.Clone(allowed)}
	}
	return nil
}

// Pin is the hash of a peer's SubjectPublicKeyInfo, with the hash it was made
// with. ParsePin and ComputePin make one; the zero value matches no key.
type Pin struct {
	hash   Hash
	digest string // raw bytes
}

// ParsePin reads a pin: the hash name, a colon and the digest in hex, as in
// "SHA-384:ab12...". A pin that is only a digest is under DefaultHash.
//
// allowed limits the hashes that are accepted, as in CheckHash. The hash is
// checked before the digest is looked at. A digest that is not hex or has
// another length than the hash gives is a *PinFormatError.
func ParsePin(pin string, allowed ...Hash) (Pin, error) {
	if pin == "" {
		return Pin{}, ErrNoPinConfigured
	}
	hash, digest := DefaultHash, pin
	if name, rest, stated := strings.Cut(pin, hashSeparator); stated {
		hash, digest = Hash(name), rest
	}
	if err := CheckHash(hash, allowed...); err != nil {
		return Pin{}, err
	}
	i, err := hashIndex(hash)
	if err != nil {
		return Pin{}, err
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != hashTable[i].size {
		return Pin{}, &PinFormatError{Hash: hash, Expected: hex.EncodedLen(hashTable[i].size), Digest: digest}
	}
	return Pin{hash: hash, digest: string(raw)}, nil
}

// ComputePin computes the pin of a certificate's key under hash, or returns an
// *UnknownHashError.
func ComputePin(cert *x509.Certificate, hash Hash) (Pin, error) {
	i, err := hashIndex(hash)
	if err != nil {
		return Pin{}, err
	}
	return Pin{hash: hash, digest: string(hashTable[i].sum(cert.RawSubjectPublicKeyInfo))}, nil
}

// Hash returns the hash the pin was made with.
func (p Pin) Hash() Hash { return p.hash }

// String returns the pin in the form ParsePin reads, with a lower-case digest.
// A pin under DefaultHash is the digest alone, which is the form of every pin
// from before a pin could state its hash.
func (p Pin) String() string {
	digest := hex.EncodeToString([]byte(p.digest))
	if p.hash == DefaultHash || p.hash == "" {
		return digest
	}
	return string(p.hash) + hashSeparator + digest
}

// Verify verifies that the end-entity certificate, certs[0], carries the key
// that the pin names. It returns nil on a match and a *PinMismatchError, which
// wraps ErrSPKIPinMismatch, otherwise. The digests are compared in constant
// time.
//
// The end-entity certificate's key is the only one the peer proves possession
// of in a TLS handshake, so the other certificates are not looked at.
func (p Pin) Verify(certs []*x509.Certificate) error {
	if p.digest == "" {
		return ErrNoPinConfigured
	}
	if len(certs) == 0 || certs[0] == nil {
		return ErrNoCertificates
	}
	actual, err := ComputePin(certs[0], p.hash)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(actual.digest), []byte(p.digest)) != 1 {
		return &PinMismatchError{Expected: p.String(), Actual: actual.String()}
	}
	return nil
}

// ComputeSPKIPin computes the pin of a certificate's key under DefaultHash and
// returns its hex digest. ComputePin takes the hash.
func ComputeSPKIPin(cert *x509.Certificate) string {
	// DefaultHash is in the table, so there is no error to return.
	pin, _ := ComputePin(cert, DefaultHash)
	return pin.String()
}

// VerifySPKIPin parses expectedPin as ParsePin does, with the hashes in
// allowed, and verifies certs against it as Pin.Verify does.
func VerifySPKIPin(certs []*x509.Certificate, expectedPin string, allowed ...Hash) error {
	pin, err := ParsePin(expectedPin, allowed...)
	if err != nil {
		return err
	}
	return pin.Verify(certs)
}

// NewPinnedTLSConfig creates the client configuration of the one-sided form: it
// verifies the server's key against the SPKI pin instead of using the system
// certificate store, and presents no certificate of its own.
//
// This is used for bootstrap scenarios where the CA certificate is not yet
// available (chicken-and-egg problem). The pin is distributed out-of-band
// and provides cryptographic assurance that we are connecting to the right server.
//
// expectedPin is read by ParsePin and may be under any hash of Hashes. To limit
// the hashes, parse the pin with ParsePin and a list, and pass its String.
//
// groups are the key-exchange groups to offer. With none, the standard
// library's default applies, which puts hybrid post-quantum groups first.
func NewPinnedTLSConfig(expectedPin string, groups ...tls.CurveID) (*tls.Config, error) {
	pin, err := ParsePin(expectedPin)
	if err != nil {
		return nil, err
	}
	return newPinnedConfig(pin, groups), nil
}

// newPinnedConfig is the configuration every pinned peer starts from, client or
// server. It accepts TLS 1.3 only.
//
// It uses the same custom-verifier pattern as the DANE and TOFU strategies:
// InsecureSkipVerify disables WebPKI verification only, VerifyConnection is the
// sole verifier, and session tickets are disabled so every connection performs
// a full handshake through it. VerifyPeerCertificate alone is not enough: it is
// skipped on a resumed session.
func newPinnedConfig(pin Pin, groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       slices.Clone(groups),
		InsecureSkipVerify:     true, //nolint:gosec // custom-verifier pattern: VerifyConnection below performs SPKI pin validation
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return pin.Verify(cs.PeerCertificates)
		},
	}
}
