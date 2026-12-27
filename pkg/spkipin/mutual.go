// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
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

	// PeerPin is the hex-encoded SHA-256 SPKI pin of the other side's key.
	// Required.
	PeerPin string

	// KeyExchangeGroups are the key-exchange groups to allow. Empty means the
	// standard library's default, which puts hybrid post-quantum groups first.
	KeyExchangeGroups []tls.CurveID
}

// MutualDialer is the client side of the two-sided form. It gives a connection
// only when both sides have presented their certificate: a server that is pinned
// but never asks for the client's certificate runs the one-sided form, and the
// dialer refuses it with ErrClientCertificateNotRequested.
//
// A *tls.Config cannot make that check, because the standard library reports
// the server's request for one connection at a time. So the dialer performs the
// handshake itself. DialContext fits http.Transport.DialTLSContext, but the
// transport does not end a dial with the request that asked for it. Client does,
// and waits for it in Close; your own transport needs the same before you
// release the private key.
//
// In TLS 1.3 a client finishes its handshake before the server has checked the
// client's certificate, so a client the server refuses learns it from the first
// read on the connection.
//
// A MutualDialer is safe for concurrent use.
type MutualDialer struct {
	config *tls.Config
	cert   *tls.Certificate
}

// NewMutualDialer creates the client side of the two-sided form.
func NewMutualDialer(cfg *MutualConfig) (*MutualDialer, error) {
	tlsConfig, cert, err := newMutualConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &MutualDialer{config: tlsConfig, cert: cert}, nil
}

// DialContext connects to addr and completes the handshake as Handshake does.
// The connection is a *tls.Conn. ctx bounds the connect and the handshake.
func (d *MutualDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.handshake(ctx, raw, host)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Handshake runs the two-sided handshake over conn. It fails with an error that
// wraps ErrSPKIPinMismatch when the server's key is not the pin, and with
// ErrClientCertificateNotRequested when the server did not ask for the client's
// certificate. It closes conn when it fails.
func (d *MutualDialer) Handshake(ctx context.Context, conn net.Conn) (*tls.Conn, error) {
	return d.handshake(ctx, conn, "")
}

func (d *MutualDialer) handshake(ctx context.Context, raw net.Conn, serverName string) (*tls.Conn, error) {
	requested := false
	config := d.config.Clone()
	config.ServerName = serverName
	// Always present the certificate. The default selection sends none at all
	// when it judges the certificate unsuitable, which the server could only
	// report as a missing one.
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		requested = true
		return d.cert, nil
	}

	conn := tls.Client(raw, config)
	err := conn.HandshakeContext(ctx)
	if err == nil && !requested {
		err = ErrClientCertificateNotRequested
	}
	if err != nil {
		// The handshake error is the reason. A failure to close adds nothing.
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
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
	tlsConfig, err := newPinnedConfig(cfg.PeerPin, cfg.KeyExchangeGroups)
	if err != nil {
		return nil, nil, err
	}
	return tlsConfig, cert, nil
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
