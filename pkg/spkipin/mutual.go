// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package spkipin

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
)

// MutualConfig configures one side of the two-sided pinned form, in which each
// side presents a certificate that carries its key and checks the other side's
// key against its pin inside the handshake. No certificate chain is validated
// on either side.
type MutualConfig struct {
	// Certificate is this side's own certificate. Its PrivateKey must be a
	// crypto.Signer for the leaf's key. Required.
	Certificate tls.Certificate

	// PeerPin is the SPKI pin of the other side's key, in the form ParsePin
	// reads. Required.
	PeerPin string

	// AllowedHashes are the hashes PeerPin may be under. Empty means every hash
	// of Hashes.
	AllowedHashes []Hash

	// KeyExchangeGroups are the key-exchange groups to allow. Empty means the
	// standard library's default, which puts hybrid post-quantum groups first.
	KeyExchangeGroups []tls.CurveID
}

// NewMutualClientTLSConfig creates the client configuration of the two-sided
// form. The handshake fails with an error that wraps ErrSPKIPinMismatch when
// the server's key is not the pin.
//
// In TLS 1.3 a client finishes its handshake before the server has checked the
// client's certificate, so a client the server refuses learns it from the first
// read on the connection.
func NewMutualClientTLSConfig(cfg *MutualConfig) (*tls.Config, error) {
	tlsConfig, cert, err := newMutualConfig(cfg)
	if err != nil {
		return nil, err
	}

	// Always present the certificate. The default selection sends none at all
	// when it judges the certificate unsuitable, which the server could only
	// report as a missing one.
	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return cert, nil
	}
	return tlsConfig, nil
}

// NewMutualServerTLSConfig creates the server configuration of the two-sided
// form. The handshake fails with an error that wraps ErrSPKIPinMismatch when
// the client's key is not the pin, and with ErrNoCertificates when the client
// presents no certificate.
func NewMutualServerTLSConfig(cfg *MutualConfig) (*tls.Config, error) {
	tlsConfig, cert, err := newMutualConfig(cfg)
	if err != nil {
		return nil, err
	}

	tlsConfig.Certificates = []tls.Certificate{*cert}
	// Requested, not required: VerifyConnection runs either way and refuses a
	// client that sent none, with a typed error.
	tlsConfig.ClientAuth = tls.RequestClientCert
	return tlsConfig, nil
}

// NewServerTLSConfig creates the server configuration of the one-sided form,
// which also serves clients that verify the certificate by a DANE record or a
// trust store. The server asks the client for no certificate. It accepts TLS
// 1.3 only. groups are as for NewPinnedTLSConfig.
func NewServerTLSConfig(cert tls.Certificate, groups ...tls.CurveID) (*tls.Config, error) {
	own, err := checkCertificate(cert)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{*own},
		CurvePreferences:       slices.Clone(groups),
		SessionTicketsDisabled: true,
	}, nil
}

// newMutualConfig validates cfg and builds what both roles share.
func newMutualConfig(cfg *MutualConfig) (*tls.Config, *tls.Certificate, error) {
	if cfg == nil {
		return nil, nil, ErrNoPinConfigured
	}
	cert, err := checkCertificate(cfg.Certificate)
	if err != nil {
		return nil, nil, err
	}
	pin, err := ParsePin(cfg.PeerPin, cfg.AllowedHashes...)
	if err != nil {
		return nil, nil, err
	}
	return newPinnedConfig(pin, cfg.KeyExchangeGroups), cert, nil
}

// checkCertificate returns cert with its leaf parsed, or an error wrapping
// ErrInvalidCertificate if it could not be used in a handshake.
func checkCertificate(cert tls.Certificate) (*tls.Certificate, error) {
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: no certificate", ErrInvalidCertificate)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: the private key is not a crypto.Signer", ErrInvalidCertificate)
	}
	public, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(leaf.PublicKey) {
		return nil, fmt.Errorf("%w: the private key does not belong to the certificate", ErrInvalidCertificate)
	}
	cert.Leaf = leaf
	return &cert, nil
}
