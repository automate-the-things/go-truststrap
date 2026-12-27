// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"crypto"
	"crypto/tls"
	"fmt"
	"slices"
)

// PeerRequest is an authenticator request that the peer made. It comes from
// ParseRequest and takes one answer, from Authenticate or Decline. It is safe for
// concurrent use.
type PeerRequest struct {
	conn    *Connection
	message []byte
	content *requestMessage
}

// ParseRequest reads an authenticator request of the peer. It first refuses a
// request of more than MaxRequestSize bytes with ErrMessageTooLarge, then one whose
// message type is that of the local role with ErrWrongRole, such as a request of
// the local endpoint that comes back. After that, ErrMalformedMessage refuses one
// that has a wrong encoding, has no signature scheme, or has a server name that is
// not a DNS host name or comes from a server. Extensions it does not know are
// ignored.
//
// It does not check whether the request context was used before: that is done when
// the request is answered. The PeerRequest does not refer to data, which the
// caller may reuse.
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
// string if the request has none. The request of a server never has one.
func (p *PeerRequest) ServerName() string { return p.content.serverName }

// Authenticate answers the request with an authenticator (RFC 9261 section 5.2).
// chain holds DER certificates, the end-entity certificate first, and signer is
// the private key of the first. The signature scheme is the first of the Config
// that the request also has and that fits the key. An ECDSA scheme fits the keys
// of its own curve only, and RSA keys have at most 8192 bits.
//
// The signer is used during the call only. Concurrent calls with one signer need
// a signer that is safe for concurrent use.
//
// A context is answered once on a connection, by Authenticate or Decline. When
// Authenticate fails, it does not use up the context, and a request that has no
// answer yet can still be answered.
//
// Authenticate first checks chain and signer. If they cannot answer the request, it
// returns, in the order of the checks, ErrNoCertificates, ErrNoSigner,
// ErrInvalidCertificate, ErrKeyMismatch or ErrNoCommonScheme, also if the context
// was used before.
//
// Then it checks the context. It returns ErrContextReused if the request has its
// answer, also through a second PeerRequest with the same context, if another call
// is making the answer, or if the context is that of a request of the local
// endpoint. For any other context it returns ErrTooManyRequests if the Connection
// has used MaxContexts contexts.
//
// Last, it makes the answer. It returns ErrSigningFailed if the signer fails, and
// ErrMessageTooLarge if the authenticator has more than MaxAuthenticatorSize bytes
// or the signature more than 65535.
//
// It does not check the validity period or the names of the certificates.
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
// refusal (RFC 9261 section 6). It does not tell the peer a reason. Like
// Authenticate, it returns ErrContextReused if the context was used before, and
// for any other context ErrTooManyRequests if the Connection has used MaxContexts
// contexts.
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
