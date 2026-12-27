// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"crypto"
	"crypto/tls"
	"fmt"
	"slices"
)

// PeerRequest is an authenticator request that the peer made. It takes one
// answer. It is safe for concurrent use.
type PeerRequest struct {
	conn    *Connection
	message []byte
	content *requestMessage
}

// ParseRequest reads an authenticator request of the peer. A request of the local
// endpoint that comes back is refused with ErrWrongRole.
func (c *Connection) ParseRequest(data []byte) (*PeerRequest, error) {
	content, err := parseRequest(data, c.role.peer())
	if err != nil {
		return nil, err
	}
	return &PeerRequest{conn: c, message: slices.Clone(data), content: content}, nil
}

// Context returns the request context.
func (p *PeerRequest) Context() []byte { return slices.Clone(p.content.context) }

// Schemes returns the signature schemes the peer accepts, in its order of
// preference. They can include schemes this build does not support.
func (p *PeerRequest) Schemes() []tls.SignatureScheme { return slices.Clone(p.content.schemes) }

// ServerName returns the host name the client asks a certificate for, or an empty
// string.
func (p *PeerRequest) ServerName() string { return p.content.serverName }

// Authenticate answers the request with an authenticator (RFC 9261 section 5.2).
// chain holds DER certificates, the end-entity certificate first, and signer is
// the private key of the first. The signature scheme is the first of the Config
// that the request also has and that fits the key.
//
// A context is answered once on a connection, by Authenticate or Decline. A
// second answer returns ErrContextReused. When Authenticate fails, the request
// stays open.
func (p *PeerRequest) Authenticate(chain [][]byte, signer crypto.Signer) ([]byte, error) {
	if len(chain) == 0 {
		return nil, ErrNoCertificates
	}
	if signer == nil {
		return nil, ErrNoSigner
	}
	certificates, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	public, ok := certificates[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(signer.Public()) {
		return nil, ErrKeyMismatch
	}
	scheme, err := p.selectScheme(signer.Public())
	if err != nil {
		return nil, err
	}

	return p.answer(func() ([]byte, error) {
		role := p.conn.role
		certificate, err := marshalCertificate(p.content.context, chain)
		if err != nil {
			return nil, err
		}
		// RFC 9261 section 5.2.2: the signature covers Hash(Handshake Context ||
		// authenticator request || Certificate).
		content := signedContent(p.conn.transcript(role, p.message, certificate))
		signature, err := sign(signer, scheme, content)
		if err != nil {
			return nil, err
		}
		certificateVerify, err := marshalCertificateVerify(scheme, signature)
		if err != nil {
			return nil, err
		}
		// RFC 9261 section 5.2.3: Finished = HMAC(Finished MAC Key, Hash(Handshake
		// Context || authenticator request || Certificate || CertificateVerify)).
		transcript := p.conn.transcript(role, p.message, certificate, certificateVerify)
		finished, err := marshalFinished(p.conn.finished(role, transcript))
		if err != nil {
			return nil, err
		}
		// RFC 9261 section 5.2.4.
		out := slices.Concat(certificate, certificateVerify, finished)
		if len(out) > MaxAuthenticatorSize {
			return nil, ErrMessageTooLarge
		}
		return out, nil
	})
}

// Decline answers the request with an empty authenticator: an authenticated
// refusal (RFC 9261 section 6).
func (p *PeerRequest) Decline() ([]byte, error) {
	return p.answer(func() ([]byte, error) {
		value, err := p.conn.emptyFinished(p.conn.role, p.message, p.content.context)
		if err != nil {
			return nil, err
		}
		return marshalFinished(value)
	})
}

// answer runs build with the request context marked as used, and frees the
// context if build fails.
func (p *PeerRequest) answer(build func() ([]byte, error)) ([]byte, error) {
	if err := p.conn.useContext(p.content.context); err != nil {
		return nil, err
	}
	out, err := build()
	if err != nil {
		p.conn.releaseContext(p.content.context)
		return nil, err
	}
	return out, nil
}

// selectScheme returns the first scheme of the Config that the request has (RFC
// 9261 section 5.2.2) and that fits the key.
func (p *PeerRequest) selectScheme(public crypto.PublicKey) (tls.SignatureScheme, error) {
	for _, scheme := range p.conn.schemes {
		if slices.Contains(p.content.schemes, scheme) && schemeFitsKey(scheme, public) {
			return scheme, nil
		}
	}
	return 0, fmt.Errorf("%w: %T", ErrNoCommonScheme, public)
}
