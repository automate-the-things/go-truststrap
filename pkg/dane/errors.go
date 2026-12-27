// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package dane implements DNS-Based Authentication of Named Entities (DANE) with
// TLSA records (RFC 6698, RFC 7671). It generates TLSA records from X.509
// certificates, looks them up in DNS, matches certificates against them, and
// builds client TLS configurations that use them in place of WebPKI
// verification.
//
// The package does not validate DNSSEC signatures. ResolverConfig.RequireAD
// makes a lookup fail unless the resolver reports that it validated the answer;
// it is off unless the caller sets it.
package dane

import "errors"

// DNS lookup errors.
var (
	// ErrNoTLSARecords indicates that the DNS answer held no TLSA record, or
	// that VerifyTLSABundle was given no records. A name that does not exist
	// gives ErrDNSLookupFailed instead.
	ErrNoTLSARecords = errors.New("dane: no TLSA records found")

	// ErrDNSLookupFailed indicates that the DNS query failed or that the
	// response code was not success (NXDOMAIN and SERVFAIL included). The
	// cause is in the error text only: errors.Is does not find it.
	ErrDNSLookupFailed = errors.New("dane: DNS lookup failed")

	// ErrDNSSECRequired indicates that ResolverConfig.RequireAD is set and
	// the DNS response did not have the Authenticated Data (AD) flag.
	ErrDNSSECRequired = errors.New("dane: DNSSEC validation required but AD flag not set")
)

// Errors from computing association data and matching certificates against TLSA
// records.
var (
	// ErrTLSAVerificationFailed indicates that no certificate satisfied any of
	// the given TLSA records.
	ErrTLSAVerificationFailed = errors.New("dane: TLSA verification failed")

	// ErrNoUsableTLSARecords indicates that none of the records is a DANE-TA
	// (usage=2) or DANE-EE (usage=3) record, the only usages that VerifyPeerChain
	// and the verified TLS configurations accept.
	ErrNoUsableTLSARecords = errors.New("dane: no DANE-TA or DANE-EE TLSA records found")

	// ErrUnsupportedSelector indicates a selector other than SelectorFullCert
	// and SelectorSPKI.
	ErrUnsupportedSelector = errors.New("dane: unsupported TLSA selector")

	// ErrUnsupportedMatching indicates a matching type other than
	// MatchingExact, MatchingSHA256 and MatchingSHA512.
	ErrUnsupportedMatching = errors.New("dane: unsupported TLSA matching type")

	// ErrUnsupportedUsage is meant for an unknown certificate usage value. No
	// function in this package returns it.
	ErrUnsupportedUsage = errors.New("dane: unsupported TLSA usage")
)

// Input validation errors.
var (
	// ErrInvalidCertificate indicates a nil certificate, or an empty chain or
	// bundle.
	ErrInvalidCertificate = errors.New("dane: invalid certificate")

	// ErrInvalidHostname indicates an empty hostname. Resolver.LookupTLSA also
	// returns it for a hostname that is longer than 253 bytes or contains a
	// NUL byte.
	ErrInvalidHostname = errors.New("dane: invalid hostname")

	// ErrInvalidPort indicates port number zero.
	ErrInvalidPort = errors.New("dane: invalid port")

	// ErrInvalidRecord indicates that VerifyTLSA was given a nil record.
	ErrInvalidRecord = errors.New("dane: invalid TLSA record")
)

// Configuration errors.
var (
	// ErrResolverConfig indicates a nil ResolverConfig or a nil TLSALookuper,
	// or that no server was configured and /etc/resolv.conf could not be read
	// or names no nameserver.
	ErrResolverConfig = errors.New("dane: invalid resolver configuration")
)
