// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dane

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
)

// commonRecordParams lists the DANE-TA parameter combinations that
// GenerateCommonTLSARecords produces: (Usage, Selector, MatchingType).
var commonRecordParams = []struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
}{
	{UsageDANETA, SelectorFullCert, MatchingSHA256}, // 2 0 1
	{UsageDANETA, SelectorSPKI, MatchingSHA256},     // 2 1 1
	{UsageDANETA, SelectorFullCert, MatchingSHA512}, // 2 0 2
	{UsageDANETA, SelectorSPKI, MatchingSHA512},     // 2 1 2
}

// GenerateTLSARecord generates a TLSA record with this package's defaults:
// Usage=2 (DANE-TA), Selector=1 (SPKI), MatchingType=1 (SHA-256).
//
// DANE-TA names a trust anchor, so cert must be the CA certificate, and the
// server must send that certificate in its TLS chain. With the SPKI selector the
// record stays valid when the certificate is reissued with the same key.
//
// The errors are those of GenerateTLSARecordFull.
func GenerateTLSARecord(cert *x509.Certificate, hostname string, port uint16) (*TLSARecordString, error) {
	return GenerateTLSARecordFull(cert, hostname, port, UsageDANETA, SelectorSPKI, MatchingSHA256)
}

// GenerateTLSARecordFull generates a TLSA record with the given usage, selector
// and matching type. The result holds the owner name "_<port>._tcp.<hostname>."
// (RFC 6698 Section 3), the hex-encoded association data, and both formatted as a
// DNS zone file line without a TTL. A trailing dot on hostname is optional.
//
// It returns ErrInvalidCertificate for a nil cert, ErrInvalidHostname for an
// empty hostname, ErrInvalidPort for port 0, and ErrUnsupportedSelector or
// ErrUnsupportedMatching for an unknown selector or matching type. The usage is
// copied to the record unchecked: pass one of the Usage constants, and a
// certificate that fits it.
func GenerateTLSARecordFull(
	cert *x509.Certificate,
	hostname string,
	port uint16,
	usage, selector, matchingType uint8,
) (*TLSARecordString, error) {
	if cert == nil {
		return nil, ErrInvalidCertificate
	}
	if hostname == "" {
		return nil, ErrInvalidHostname
	}
	if port == 0 {
		return nil, ErrInvalidPort
	}

	data, err := ComputeTLSAData(cert, selector, matchingType)
	if err != nil {
		return nil, err
	}

	name := formatTLSAName(hostname, port)
	hexData := hex.EncodeToString(data)
	zoneLine := fmt.Sprintf("%s IN TLSA %d %d %d %s", name, usage, selector, matchingType, hexData)

	return &TLSARecordString{
		Name:         name,
		Usage:        usage,
		Selector:     selector,
		MatchingType: matchingType,
		HexData:      hexData,
		ZoneLine:     zoneLine,
	}, nil
}

// GenerateCommonTLSARecords generates four DANE-TA (Usage=2) records for the CA
// certificate cert: both selectors (full certificate and SPKI), each with
// SHA-256 and SHA-512. In order they are 2 0 1, 2 1 1, 2 0 2 and 2 1 2. One
// matching record is enough for a client, so publish any or all of them.
//
// It returns ErrInvalidCertificate for a nil cert, ErrInvalidHostname for an
// empty hostname and ErrInvalidPort for port 0.
func GenerateCommonTLSARecords(cert *x509.Certificate, hostname string, port uint16) ([]*TLSARecordString, error) {
	if cert == nil {
		return nil, ErrInvalidCertificate
	}
	if hostname == "" {
		return nil, ErrInvalidHostname
	}
	if port == 0 {
		return nil, ErrInvalidPort
	}

	records := make([]*TLSARecordString, 0, len(commonRecordParams))
	for _, p := range commonRecordParams {
		rec, err := GenerateTLSARecordFull(cert, hostname, port, p.Usage, p.Selector, p.MatchingType)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}

	return records, nil
}
