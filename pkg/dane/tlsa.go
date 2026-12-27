// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dane

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
)

// SelectorFunc returns the part of a certificate that a TLSA selector names. For
// SelectorFullCert that is the full DER-encoded certificate; for SelectorSPKI it
// is the DER-encoded SubjectPublicKeyInfo. The result shares memory with the
// certificate, so the caller must not modify it.
type SelectorFunc func(cert *x509.Certificate) []byte

// selectorFuncs maps each supported selector to its function.
var selectorFuncs = map[uint8]SelectorFunc{
	SelectorFullCert: func(c *x509.Certificate) []byte { return c.Raw },
	SelectorSPKI:     func(c *x509.Certificate) []byte { return c.RawSubjectPublicKeyInfo },
}

// MatcherFunc applies a TLSA matching type to the selected data. For
// MatchingExact it returns the same slice; for MatchingSHA256 and MatchingSHA512
// it returns the hash digest in a new slice.
type MatcherFunc func(data []byte) []byte

// matcherFuncs maps each supported matching type to its function.
var matcherFuncs = map[uint8]MatcherFunc{
	MatchingExact:  func(d []byte) []byte { return d },
	MatchingSHA256: func(d []byte) []byte { h := sha256.Sum256(d); return h[:] },
	MatchingSHA512: func(d []byte) []byte { h := sha512.Sum512(d); return h[:] },
}

// ComputeTLSAData computes the TLSA Certificate Association Data (RFC 6698
// Section 2.1.4) of a certificate. The selector picks the part of the certificate
// (full certificate or SPKI), and the matching type says whether that part is
// used as is or hashed with SHA-256 or SHA-512.
//
// cert must be a parsed certificate, as x509.ParseCertificate returns: the data
// comes from its raw DER fields. With MatchingExact the result shares memory with
// cert, so the caller must not modify it.
//
// It returns ErrInvalidCertificate for a nil cert, and ErrUnsupportedSelector or
// ErrUnsupportedMatching for an unknown selector or matching type.
func ComputeTLSAData(cert *x509.Certificate, selector, matchingType uint8) ([]byte, error) {
	if cert == nil {
		return nil, ErrInvalidCertificate
	}
	selectorFn, ok := selectorFuncs[selector]
	if !ok {
		return nil, ErrUnsupportedSelector
	}
	matcherFn, ok := matcherFuncs[matchingType]
	if !ok {
		return nil, ErrUnsupportedMatching
	}
	selected := selectorFn(cert)
	return matcherFn(selected), nil
}

// VerifyTLSA reports whether a certificate matches a TLSA record: nil means it
// does. It computes the association data with the record's selector and matching
// type and compares it with record.CertData using subtle.ConstantTimeCompare.
//
// Only the association data is compared. The record's usage and the
// certificate's hostname, validity period and issuer are not checked; use
// VerifyPeerChain to verify a server.
//
// It returns ErrTLSAVerificationFailed when the data differs,
// ErrInvalidCertificate for a nil cert, ErrInvalidRecord for a nil record, and
// ErrUnsupportedSelector or ErrUnsupportedMatching when the record has an unknown
// selector or matching type.
func VerifyTLSA(cert *x509.Certificate, record *TLSARecord) error {
	if cert == nil {
		return ErrInvalidCertificate
	}
	if record == nil {
		return ErrInvalidRecord
	}
	computed, err := ComputeTLSAData(cert, record.Selector, record.MatchingType)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(computed, record.CertData) != 1 {
		return ErrTLSAVerificationFailed
	}
	return nil
}

// VerifyTLSABundle verifies that at least one certificate in the bundle matches
// at least one TLSA record, as VerifyTLSA defines a match. One match is enough:
// success says nothing about the other certificates in the bundle. Like
// VerifyTLSA it ignores the record's usage, so pass only records of the usages
// you accept. To verify the chain a TLS server presents, use VerifyPeerChain.
//
// Nil certificates, nil records and records with an unknown selector or matching
// type are skipped. It returns ErrInvalidCertificate when certs is empty,
// ErrNoTLSARecords when records is empty, and ErrTLSAVerificationFailed when
// nothing matches.
func VerifyTLSABundle(certs []*x509.Certificate, records []*TLSARecord) error {
	if len(certs) == 0 {
		return ErrInvalidCertificate
	}
	if len(records) == 0 {
		return ErrNoTLSARecords
	}
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		for _, record := range records {
			if record == nil {
				continue
			}
			if err := VerifyTLSA(cert, record); err == nil {
				return nil
			}
		}
	}
	return ErrTLSAVerificationFailed
}
