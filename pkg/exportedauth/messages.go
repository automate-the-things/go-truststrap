// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// Handshake message types: RFC 8446 section 4, and RFC 9261 section 8.3 for
// client_certificate_request.
const (
	typeCertificate              uint8 = 11
	typeCertificateRequest       uint8 = 13
	typeCertificateVerify        uint8 = 15
	typeClientCertificateRequest uint8 = 17
	typeFinished                 uint8 = 20
)

// Extension types: RFC 6066 section 3 and RFC 8446 section 4.2.
const (
	extensionServerName          uint16 = 0
	extensionSignatureAlgorithms uint16 = 13
)

// nameTypeHostName is the host_name type of RFC 6066 section 3.
const nameTypeHostName uint8 = 0

const (
	// MaxRequestSize is the size in bytes of the largest request that is read.
	MaxRequestSize = 1 << 16

	// MaxAuthenticatorSize is the size in bytes of the largest authenticator that
	// is made or read. crypto/tls has the same limit for a Certificate message.
	MaxAuthenticatorSize = 1 << 18

	// maxSchemes bounds the scheme list of a request that this package makes.
	maxSchemes = 256
)

// requestType returns the message type of a request made by role (RFC 9261
// section 4).
func requestType(role Role) uint8 {
	if role == RoleClient {
		return typeClientCertificateRequest
	}
	return typeCertificateRequest
}

// marshalHandshake encodes a handshake message: type, 24-bit length and body
// (RFC 8446 section 4).
func marshalHandshake(messageType uint8, body cryptobyte.BuilderContinuation) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(messageType)
	b.AddUint24LengthPrefixed(body)
	out, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageTooLarge, err)
	}
	return out, nil
}

// readHandshake reads one handshake message of messageType from s. It returns
// the whole message and its body.
func readHandshake(s *cryptobyte.String, messageType uint8) (message []byte, body cryptobyte.String, ok bool) {
	start := *s
	var got uint8
	if !s.ReadUint8(&got) || got != messageType || !s.ReadUint24LengthPrefixed(&body) {
		return nil, nil, false
	}
	return start[:len(start)-len(*s)], body, true
}

// requestMessage is the content of a CertificateRequest or
// ClientCertificateRequest message.
type requestMessage struct {
	context    []byte
	schemes    []tls.SignatureScheme
	serverName string
}

// marshal encodes the request of an endpoint with the given role (RFC 9261
// section 4). signature_algorithms is mandatory (RFC 9261 section 7.1).
func (m *requestMessage) marshal(role Role) ([]byte, error) {
	return marshalHandshake(requestType(role), func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(m.context) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			// RFC 8446 section 4.2.3.
			b.AddUint16(extensionSignatureAlgorithms)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, scheme := range m.schemes {
						b.AddUint16(uint16(scheme))
					}
				})
			})
			if m.serverName == "" {
				return
			}
			// RFC 6066 section 3.
			b.AddUint16(extensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(nameTypeHostName)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(m.serverName)) })
				})
			})
		})
	})
}

// parseRequest decodes a request made by an endpoint of the role sender.
// Extensions it does not know are ignored (RFC 9261 section 5.2.1).
func parseRequest(data []byte, sender Role) (*requestMessage, error) {
	if len(data) > MaxRequestSize {
		return nil, ErrMessageTooLarge
	}
	if len(data) > 0 && data[0] == requestType(sender.peer()) {
		return nil, ErrWrongRole
	}
	s := cryptobyte.String(data)
	_, body, ok := readHandshake(&s, requestType(sender))
	var context, extensions cryptobyte.String
	if !ok || !s.Empty() ||
		!body.ReadUint8LengthPrefixed(&context) ||
		!body.ReadUint16LengthPrefixed(&extensions) ||
		!body.Empty() {
		return nil, fmt.Errorf("%w: request", ErrMalformedMessage)
	}

	m := &requestMessage{context: slices.Clone([]byte(context))}
	seen := make(map[uint16]struct{})
	for !extensions.Empty() {
		var extension uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&extension) || !extensions.ReadUint16LengthPrefixed(&data) {
			return nil, fmt.Errorf("%w: request extensions", ErrMalformedMessage)
		}
		// RFC 8446 section 4.2: one extension of each type.
		if _, duplicate := seen[extension]; duplicate {
			return nil, fmt.Errorf("%w: duplicate extension %d", ErrMalformedMessage, extension)
		}
		seen[extension] = struct{}{}

		switch extension {
		case extensionSignatureAlgorithms:
			if m.schemes, ok = parseSchemes(data); !ok {
				return nil, fmt.Errorf("%w: signature_algorithms", ErrMalformedMessage)
			}
		case extensionServerName:
			// RFC 9261 section 4: in a ClientCertificateRequest only.
			if sender != RoleClient {
				return nil, fmt.Errorf("%w: server_name in a CertificateRequest", ErrMalformedMessage)
			}
			if m.serverName, ok = parseServerName(data); !ok {
				return nil, fmt.Errorf("%w: server_name", ErrMalformedMessage)
			}
		}
	}
	if len(m.schemes) == 0 {
		return nil, fmt.Errorf("%w: no signature_algorithms", ErrMalformedMessage)
	}
	return m, nil
}

// parseSchemes decodes a signature_algorithms extension (RFC 8446 section 4.2.3).
func parseSchemes(data cryptobyte.String) ([]tls.SignatureScheme, bool) {
	var list cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() || list.Empty() {
		return nil, false
	}
	schemes := make([]tls.SignatureScheme, 0, len(list)/2)
	for !list.Empty() {
		var scheme uint16
		if !list.ReadUint16(&scheme) {
			return nil, false
		}
		schemes = append(schemes, tls.SignatureScheme(scheme))
	}
	return schemes, true
}

// parseServerName decodes a server_name extension with one host name (RFC 6066
// section 3).
func parseServerName(data cryptobyte.String) (string, bool) {
	var list, name cryptobyte.String
	var nameType uint8
	if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() ||
		!list.ReadUint8(&nameType) || nameType != nameTypeHostName ||
		!list.ReadUint16LengthPrefixed(&name) || !list.Empty() ||
		!validServerName(string(name)) {
		return "", false
	}
	return string(name), true
}

// validServerName reports whether name can be a host_name of RFC 6066 section 3:
// a DNS host name without a trailing dot. Its labels are those of RFC 1123
// section 2.1: 1 to 63 letters, digits and hyphens, with no hyphen at either end.
// The last label is not all digits, so an IPv4 address is not a name.
func validServerName(name string) bool {
	if len(name) > 253 {
		return false
	}
	numeric := false
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		numeric = true
		for i := range len(label) {
			switch c := label[i]; {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				numeric = false
			default:
				return false
			}
		}
	}
	return !numeric
}

// marshalCertificate encodes a Certificate message without extensions (RFC 8446
// section 4.4.2).
func marshalCertificate(context []byte, chain [][]byte) ([]byte, error) {
	return marshalHandshake(typeCertificate, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(context) })
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, certificate := range chain {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(certificate) })
				b.AddUint16(0) // no extensions
			}
		})
	})
}

// marshalCertificateVerify encodes a CertificateVerify message (RFC 8446 section
// 4.4.3).
func marshalCertificateVerify(scheme tls.SignatureScheme, signature []byte) ([]byte, error) {
	return marshalHandshake(typeCertificateVerify, func(b *cryptobyte.Builder) {
		b.AddUint16(uint16(scheme))
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(signature) })
	})
}

// marshalFinished encodes a Finished message (RFC 8446 section 4.4.4).
func marshalFinished(value []byte) ([]byte, error) {
	return marshalHandshake(typeFinished, func(b *cryptobyte.Builder) { b.AddBytes(value) })
}

// authenticatorMessage is a decoded authenticator. An empty authenticator has
// only the finished field.
type authenticatorMessage struct {
	certificate       []byte // the whole Certificate message
	certificateVerify []byte // the whole CertificateVerify message
	finished          []byte // the value in the Finished message

	context   []byte
	chain     [][]byte
	scheme    tls.SignatureScheme
	signature []byte
}

// empty reports whether m is an empty authenticator (RFC 9261 section 6).
func (m *authenticatorMessage) empty() bool { return m.certificate == nil }

// parseAuthenticator decodes an authenticator: Certificate, CertificateVerify and
// Finished (RFC 9261 section 5.2.4), or Finished alone (section 6). The result
// refers to data.
func parseAuthenticator(data []byte) (*authenticatorMessage, error) {
	if len(data) > MaxAuthenticatorSize {
		return nil, ErrMessageTooLarge
	}
	m := &authenticatorMessage{}
	s := cryptobyte.String(data)
	var body cryptobyte.String
	var ok bool

	if len(data) == 0 || data[0] != typeFinished {
		if m.certificate, body, ok = readHandshake(&s, typeCertificate); !ok || !m.parseCertificate(body) {
			return nil, fmt.Errorf("%w: Certificate", ErrMalformedMessage)
		}
		if m.certificateVerify, body, ok = readHandshake(&s, typeCertificateVerify); !ok || !m.parseCertificateVerify(body) {
			return nil, fmt.Errorf("%w: CertificateVerify", ErrMalformedMessage)
		}
	}
	if _, body, ok = readHandshake(&s, typeFinished); !ok || !s.Empty() {
		return nil, fmt.Errorf("%w: Finished", ErrMalformedMessage)
	}
	m.finished = body
	return m, nil
}

// parseCertificate decodes the body of a Certificate message (RFC 8446 section
// 4.4.2). The requests of this package ask for no extension that a certificate
// entry can carry, so an entry with one is refused (RFC 9261 section 5.2.1).
func (m *authenticatorMessage) parseCertificate(body cryptobyte.String) bool {
	var context, list cryptobyte.String
	if !body.ReadUint8LengthPrefixed(&context) || !body.ReadUint24LengthPrefixed(&list) || !body.Empty() || list.Empty() {
		return false
	}
	m.context = context
	for !list.Empty() {
		var certificate, extensions cryptobyte.String
		if !list.ReadUint24LengthPrefixed(&certificate) || certificate.Empty() ||
			!list.ReadUint16LengthPrefixed(&extensions) || !extensions.Empty() {
			return false
		}
		m.chain = append(m.chain, certificate)
	}
	return true
}

// parseCertificateVerify decodes the body of a CertificateVerify message (RFC
// 8446 section 4.4.3).
func (m *authenticatorMessage) parseCertificateVerify(body cryptobyte.String) bool {
	var scheme uint16
	var signature cryptobyte.String
	if !body.ReadUint16(&scheme) || !body.ReadUint16LengthPrefixed(&signature) || !body.Empty() {
		return false
	}
	m.scheme = tls.SignatureScheme(scheme)
	m.signature = signature
	return true
}
