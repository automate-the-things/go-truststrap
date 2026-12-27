// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"sync/atomic"
)

// oidKeyUsage is the Key Usage extension of RFC 5280 section 4.2.1.3.
var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// contextSize is the length of the request contexts this package makes.
const contextSize = 32

// RequestOptions are the optional parts of a request.
type RequestOptions struct {
	// ServerName is the DNS host name whose certificate the client asks for. It
	// guides the server's choice and is not checked against the certificate:
	// that is part of the ValidateFunc. Only a client may set it. An IP address
	// or a name with a trailing dot is refused, and an internationalized name
	// must be in its ASCII form. If it is empty, the request has no server name.
	ServerName string
}

// Request is an authenticator request that the local endpoint made. It comes from
// Connection.NewRequest: the zero value cannot be used. It takes one answer, which
// copies of the struct share, and it does not expire. It is safe for concurrent
// use.
type Request struct {
	conn     *Connection
	context  []byte
	message  []byte
	answered *atomic.Bool // a pointer, so that a copy is not a second request
}

// ValidateFunc validates the certificate chain of an authenticator, the
// end-entity certificate first, in the order the peer sent it. It is called when
// the binding, the signature and the Finished value are right, and at most once
// for a Request. The chain has at least one certificate. An error refuses the
// authenticator.
//
// Nothing else checks the issuers, the validity periods, the names, the extended
// key usage, the revocation or the algorithms that sign the certificates.
type ValidateFunc func(chain []*x509.Certificate) error

// Identity is what a valid authenticator proves. The certificates are as
// trustworthy as the ValidateFunc that accepted them.
type Identity struct {
	// Chain is the certificate chain, the end-entity certificate first. The
	// peer holds the private key of the first certificate.
	Chain []*x509.Certificate

	// Scheme is the signature scheme of the proof.
	Scheme tls.SignatureScheme
}

// NewRequest makes an authenticator request with a fresh random context. It asks
// for the signature schemes of the Config. The context counts towards MaxContexts,
// also if the peer never answers.
//
// It returns ErrInvalidServerName if opts has a server name and that name is not a
// DNS host name or the local endpoint is a server. A server can make a request
// without a server name. After that check, it returns ErrTooManyRequests if the
// Connection has used MaxContexts contexts.
func (c *Connection) NewRequest(opts RequestOptions) (*Request, error) {
	// RFC 9261 section 4: the context is unique on the connection and
	// unpredictable to the peer.
	context := make([]byte, contextSize)
	if _, err := rand.Read(context); err != nil {
		return nil, fmt.Errorf("exportedauth: random context: %w", err)
	}
	return c.newRequest(context, opts)
}

// newRequest makes a request with the given context.
func (c *Connection) newRequest(context []byte, opts RequestOptions) (*Request, error) {
	if opts.ServerName != "" && (c.role != RoleClient || !validServerName(opts.ServerName)) {
		return nil, ErrInvalidServerName
	}
	m := requestMessage{context: context, schemes: c.schemes, serverName: opts.ServerName}
	message, err := m.marshal(c.role)
	if err != nil {
		return nil, err
	}
	if err := c.useContext(context); err != nil {
		return nil, err
	}
	return &Request{conn: c, context: context, message: message, answered: new(atomic.Bool)}, nil
}

// Bytes returns the encoded request, to be sent to the peer.
func (r *Request) Bytes() []byte { return slices.Clone(r.message) }

// Context returns the request context. The answer carries the same value, unless
// the peer declines.
func (r *Request) Context() []byte { return slices.Clone(r.context) }

// Verify checks that authenticator is the peer's answer to r, made on the same
// connection, and returns the identity it proves (RFC 9261 section 7.4).
//
// The first authentic answer is the only one. It gives an Identity,
// ErrPeerDeclined or ErrCertificateRejected, and every later call for this request
// that passes validate returns ErrAlreadyAnswered, whatever the authenticator is.
// So does a concurrent call with another authentic answer. The request is closed
// before validate is called.
//
// An authenticator refused for another reason is not an answer, and the request
// stays open. The reasons, in the order of the checks, are ErrMessageTooLarge,
// ErrMalformedMessage, ErrContextMismatch, ErrSchemeNotAllowed,
// ErrFinishedMismatch, ErrInvalidCertificate and ErrInvalidSignature.
//
// The caller must pass validate: without it, Verify checks nothing and returns
// ErrNoValidator, also if the request already had its answer.
//
// The Identity does not refer to authenticator, which the caller may reuse.
func (r *Request) Verify(authenticator []byte, validate ValidateFunc) (*Identity, error) {
	if validate == nil {
		return nil, ErrNoValidator
	}
	if r.answered.Load() {
		return nil, ErrAlreadyAnswered
	}
	m, err := parseAuthenticator(authenticator)
	if err != nil {
		return nil, err
	}
	if m.empty() {
		return nil, r.verifyEmpty(m)
	}
	if !bytes.Equal(m.context, r.context) {
		return nil, ErrContextMismatch
	}
	// RFC 9261 section 5.2.2: the scheme is one of those in the request.
	if !slices.Contains(r.conn.schemes, m.scheme) {
		return nil, fmt.Errorf("%w: %v", ErrSchemeNotAllowed, m.scheme)
	}

	sender := r.conn.role.peer()
	// RFC 9261 section 5.2.3: Finished = HMAC(Finished MAC Key, Hash(Handshake
	// Context || authenticator request || Certificate || CertificateVerify)).
	transcript := r.conn.transcript(sender, r.message, m.certificate, m.certificateVerify)
	if !hmac.Equal(m.finished, r.conn.finished(sender, transcript)) {
		return nil, ErrFinishedMismatch
	}

	chain, err := parseChain(m.chain)
	if err != nil {
		return nil, err
	}
	// RFC 9261 section 5.2.2: the signature covers Hash(Handshake Context ||
	// authenticator request || Certificate).
	content := signedContent(r.conn.transcript(sender, r.message, m.certificate))
	if err := verifySignature(chain[0].PublicKey, m.scheme, content, m.signature); err != nil {
		return nil, err
	}

	if !r.answered.CompareAndSwap(false, true) {
		return nil, ErrAlreadyAnswered
	}
	if err := validate(slices.Clone(chain)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateRejected, err)
	}
	return &Identity{Chain: chain, Scheme: m.scheme}, nil
}

// verifyEmpty checks an empty authenticator. An authentic one gives
// ErrPeerDeclined: RFC 9261 section 7.4 returns it as invalid.
func (r *Request) verifyEmpty(m *authenticatorMessage) error {
	sender := r.conn.role.peer()
	value, err := r.conn.emptyFinished(sender, r.message, r.context)
	if err != nil {
		return err
	}
	if !hmac.Equal(m.finished, value) {
		return ErrFinishedMismatch
	}
	if !r.answered.CompareAndSwap(false, true) {
		return ErrAlreadyAnswered
	}
	return ErrPeerDeclined
}

// emptyFinished returns the Finished value of an empty authenticator sent by
// role: HMAC(Finished MAC Key, Hash(Handshake Context || authenticator request ||
// Certificate)), with a Certificate message that has no entries (RFC 9261
// section 6).
func (c *Connection) emptyFinished(role Role, request, context []byte) ([]byte, error) {
	certificate, err := marshalCertificate(context, nil)
	if err != nil {
		return nil, err
	}
	return c.finished(role, c.transcript(role, request, certificate)), nil
}

// parseChain parses the certificates and checks that the key of the first one may
// sign. The result does not refer to der.
func parseChain(der [][]byte) ([]*x509.Certificate, error) {
	chain := make([]*x509.Certificate, 0, len(der))
	for _, data := range der {
		// An x509.Certificate refers to the bytes it is parsed from, and der can
		// be part of a buffer that the application reuses.
		certificate, err := x509.ParseCertificate(slices.Clone(data))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
		}
		chain = append(chain, certificate)
	}
	// RFC 8446 section 4.4.2.2: the digitalSignature bit is set if the
	// certificate has a Key Usage extension. KeyUsage is zero without the
	// extension and also for one with no bit set, so look for the extension.
	hasKeyUsage := slices.ContainsFunc(chain[0].Extensions, func(extension pkix.Extension) bool {
		return extension.Id.Equal(oidKeyUsage)
	})
	if hasKeyUsage && chain[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: key usage does not allow signatures", ErrInvalidCertificate)
	}
	return chain, nil
}

// AuthenticatorContext returns the request context that an authenticator carries,
// so that an application with several open requests can find the right one (RFC
// 9261 section 7.2). An empty authenticator carries none, and the result is then
// nil, without an error.
//
// Only the size and then the encoding are checked, with ErrMessageTooLarge and
// ErrMalformedMessage. Use the context to choose the Request, and trust nothing
// before Request.Verify.
func AuthenticatorContext(authenticator []byte) ([]byte, error) {
	m, err := parseAuthenticator(authenticator)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(m.context), nil
}
