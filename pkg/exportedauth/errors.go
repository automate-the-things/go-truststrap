// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import "errors"

// The errors of this package. Compare them with errors.Is: many are returned
// wrapped, with details or with the error that caused them.
var (
	// ErrInvalidRole is returned when the role is neither RoleClient nor RoleServer.
	ErrInvalidRole = errors.New("exportedauth: role is neither client nor server")

	// ErrNoSchemes is returned when the caller's list of signature schemes is empty.
	ErrNoSchemes = errors.New("exportedauth: no signature scheme allowed")

	// ErrUnsupportedScheme is returned when the caller's list holds a signature
	// scheme that this build cannot make or check, or that TLS 1.3 does not
	// allow in a CertificateVerify message.
	ErrUnsupportedScheme = errors.New("exportedauth: unsupported signature scheme")

	// ErrNotTLS13 is returned when the connection is not a TLS 1.3 connection.
	ErrNotTLS13 = errors.New("exportedauth: connection is not TLS 1.3")

	// ErrHandshakeIncomplete is returned when the handshake has not finished.
	ErrHandshakeIncomplete = errors.New("exportedauth: TLS handshake is not complete")

	// ErrUnsupportedCipherSuite is returned when the cipher suite is not a TLS
	// 1.3 suite with a known hash function.
	ErrUnsupportedCipherSuite = errors.New("exportedauth: unsupported cipher suite")

	// ErrNoExporter is returned when the connection state is nil, or the
	// connection gives no exporter, or its exporter fails or returns a wrong
	// number of bytes.
	ErrNoExporter = errors.New("exportedauth: connection gives no exporter")

	// ErrInvalidServerName is returned when a request is made with a server
	// name that is not a DNS host name, or when a server makes a request with
	// any server name.
	ErrInvalidServerName = errors.New("exportedauth: invalid server name")

	// ErrContextReused is returned when a request context was already used on
	// this connection: the peer's request has its answer or is being answered
	// by another call, or its context is that of a request of the local
	// endpoint.
	ErrContextReused = errors.New("exportedauth: request context already used on this connection")

	// ErrTooManyRequests is returned when a connection has used MaxContexts
	// request contexts.
	ErrTooManyRequests = errors.New("exportedauth: too many requests on this connection")

	// ErrMalformedMessage is returned when a message from the peer does not
	// have the encoding that RFC 9261 and RFC 8446 define, lacks the
	// signature_algorithms extension, or holds an extension or a server name
	// that is not allowed there.
	ErrMalformedMessage = errors.New("exportedauth: malformed message")

	// ErrMessageTooLarge is returned when a message is larger than this
	// package accepts or makes, or when the caller's list of signature schemes
	// is too long for a request.
	ErrMessageTooLarge = errors.New("exportedauth: message too large")

	// ErrWrongRole is returned when a request was made by an endpoint of the
	// same role as the one that reads it.
	ErrWrongRole = errors.New("exportedauth: request comes from an endpoint of the same role")

	// ErrInvalidCertificate is returned when a certificate cannot be parsed, or
	// the key usage of the end-entity certificate does not allow signatures.
	ErrInvalidCertificate = errors.New("exportedauth: invalid certificate")

	// ErrNoCertificates is returned when an answer is made without a certificate.
	ErrNoCertificates = errors.New("exportedauth: no certificates")

	// ErrNoSigner is returned when an answer is made without a private key.
	ErrNoSigner = errors.New("exportedauth: no signer")

	// ErrKeyMismatch is returned when the private key is not the key of the
	// end-entity certificate, or that certificate has a key of a type that Go
	// does not know.
	ErrKeyMismatch = errors.New("exportedauth: signer does not match the certificate")

	// ErrNoCommonScheme is returned when no signature scheme is in the caller's
	// list and in the request and also fits the key.
	ErrNoCommonScheme = errors.New("exportedauth: no common signature scheme for this key")

	// ErrSigningFailed is returned when the private key fails to sign. The
	// error of the signer is wrapped.
	ErrSigningFailed = errors.New("exportedauth: signing failed")

	// ErrNoValidator is returned when an authenticator is checked without a
	// callback that validates its certificate.
	ErrNoValidator = errors.New("exportedauth: no certificate validation callback")

	// ErrContextMismatch is returned when an authenticator carries the context of
	// another request. An empty authenticator carries none, so one that answers
	// another request gives ErrFinishedMismatch.
	ErrContextMismatch = errors.New("exportedauth: authenticator answers another request")

	// ErrSchemeNotAllowed is returned when an authenticator is signed with a
	// scheme outside the caller's list. Neither its signature nor its Finished
	// value has been checked, so it may not come from the peer.
	ErrSchemeNotAllowed = errors.New("exportedauth: signature scheme not allowed")

	// ErrFinishedMismatch is returned when the Finished value is wrong: the
	// authenticator was made on another connection or in the other role, it or
	// the request was changed, or it is an empty one for another request.
	ErrFinishedMismatch = errors.New("exportedauth: Finished value does not match")

	// ErrInvalidSignature is returned when the signature of the
	// CertificateVerify message does not verify, or its scheme does not fit the
	// key of the certificate.
	ErrInvalidSignature = errors.New("exportedauth: invalid signature")

	// ErrAlreadyAnswered is returned when the request already had its answer.
	ErrAlreadyAnswered = errors.New("exportedauth: request already answered")

	// ErrPeerDeclined is returned when the peer answered with an authentic
	// empty authenticator: it has no suitable certificate, or does not want to
	// present one.
	ErrPeerDeclined = errors.New("exportedauth: peer declined to authenticate")

	// ErrCertificateRejected is returned when the caller's callback refuses the
	// certificate. The callback's error is wrapped.
	ErrCertificateRejected = errors.New("exportedauth: certificate rejected")
)
