// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package exportedauth makes and checks the exported authenticators of RFC
// 9261. With one, a peer of an established TLS 1.3 connection proves that it
// holds the private key of a further certificate, and the proof is bound to that
// connection.
//
// One side makes a request with Connection.NewRequest and sends its bytes to
// the peer. The peer reads them with Connection.ParseRequest and answers with
// PeerRequest.Authenticate or PeerRequest.Decline. The first side checks the
// answer with Request.Verify. The application carries the messages, on the TLS
// connection itself or on a channel that is as secure.
//
// The package checks the binding, the signature and the Finished value. It holds
// no trust store: validating the certificate is the caller's callback.
//
// Every authenticator answers a request. The spontaneous server authenticators
// of RFC 9261 section 3 are neither made nor accepted.
package exportedauth

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	_ "crypto/sha512" // registers SHA-384 and SHA-512
	"crypto/tls"
	"fmt"
	"slices"
	"sync"
)

// The exporter labels of RFC 9261 section 5.1. The role in the label is the role
// of the endpoint that sends the authenticator.
const (
	labelClientHandshakeContext = "EXPORTER-client authenticator handshake context"
	labelServerHandshakeContext = "EXPORTER-server authenticator handshake context"
	labelClientFinishedKey      = "EXPORTER-client authenticator finished key"
	labelServerFinishedKey      = "EXPORTER-server authenticator finished key"
)

// The cipher suites of RFC 8446 appendix B.4 that crypto/tls does not name.
const (
	suiteAES128CCMSHA256  uint16 = 0x1304
	suiteAES128CCM8SHA256 uint16 = 0x1305
)

// MaxContexts is the number of request contexts, of both directions together,
// that one Connection accepts. A context counts from the time NewRequest makes it
// or the peer's request is answered, and as long as the Connection exists.
// ParseRequest alone does not count. The limit bounds the memory for contexts.
const MaxContexts = 1 << 14

// Role is the TLS role of an endpoint.
type Role uint8

const (
	// RoleClient is the endpoint that opened the TLS connection.
	RoleClient Role = iota + 1
	// RoleServer is the endpoint that accepted the TLS connection.
	RoleServer
)

// String returns "client" or "server", or "Role(n)" for any other value n.
func (r Role) String() string {
	switch r {
	case RoleClient:
		return "client"
	case RoleServer:
		return "server"
	default:
		return fmt.Sprintf("Role(%d)", uint8(r))
	}
}

// peer returns the other role.
func (r Role) peer() Role {
	if r == RoleClient {
		return RoleServer
	}
	return RoleClient
}

// Config is what a Connection needs to know from the caller.
type Config struct {
	// Role is the role of the local endpoint in the TLS connection. Required.
	Role Role

	// Schemes are the signature schemes the caller's policy allows, in order of
	// preference. A request asks for them, an answer is signed with one of
	// them, and an authenticator signed with another is refused. Required: there
	// is no default. The list holds at most 256 schemes, all of them from
	// SupportedSchemes. The Connection keeps a copy.
	Schemes []tls.SignatureScheme
}

// Exporter is the exporter of a TLS 1.3 connection (RFC 8446 section 7.5),
// computed from its exporter_master_secret and never from the
// early_exporter_master_secret. It returns length bytes. The context it gets is
// empty and not nil. The package copies the result and does not clear the returned
// slice.
type Exporter func(label string, context []byte, length int) ([]byte, error)

// ExporterParams describes a TLS 1.3 connection of a TLS library other than
// crypto/tls. The handshake must be complete: a server must have verified the
// client's Finished message (RFC 9261 section 9).
type ExporterParams struct {
	// Version is the negotiated protocol version. It must be tls.VersionTLS13.
	Version uint16

	// CipherSuite is the negotiated cipher suite. It selects the hash function
	// and must be one of the five suites of RFC 8446 appendix B.4.
	CipherSuite uint16

	// Export is the exporter of the connection. Required.
	Export Exporter
}

// Connection is the local endpoint of one TLS 1.3 connection. It remembers the
// request contexts used on it, so make one Connection for a TLS connection and
// keep it as long as that connection. Two of them for one TLS connection do not
// know each other's contexts.
//
// A Connection holds secrets that are derived from the TLS connection, and has no
// method that clears them. Drop it when the TLS connection closes.
//
// Make one with NewConnection or NewConnectionFromExporter: the zero value cannot
// be used. A Connection is safe for concurrent use.
type Connection struct {
	role    Role
	schemes []tls.SignatureScheme
	hash    crypto.Hash
	client  authenticatorKeys
	server  authenticatorKeys

	mu       sync.Mutex
	contexts map[[sha256.Size]byte]struct{}
}

// authenticatorKeys are the exporter values for the authenticators that one role
// sends (RFC 9261 section 5.1).
type authenticatorKeys struct {
	handshakeContext []byte
	finishedKey      []byte
}

// NewConnection returns the Connection for an established crypto/tls connection.
// Take state from the ConnectionState method of the tls.Conn after the handshake.
// It is not kept.
//
// It first returns ErrNoExporter if state is nil, and then ErrHandshakeIncomplete
// before the end of the handshake, also if cfg is wrong. The other errors are those
// of NewConnectionFromExporter, in the same order. The last of them is
// ErrNoExporter if state gives no exporter. A tls.Config that allows renegotiation
// has that effect, also on a TLS 1.3 connection.
func NewConnection(state *tls.ConnectionState, cfg Config) (*Connection, error) {
	if state == nil {
		return nil, ErrNoExporter
	}
	if !state.HandshakeComplete {
		return nil, ErrHandshakeIncomplete
	}
	return NewConnectionFromExporter(ExporterParams{
		Version:     state.Version,
		CipherSuite: state.CipherSuite,
		Export:      stateExporter(state),
	}, cfg)
}

// stateExporter returns the exporter of state. A ConnectionState that does not
// come from a tls.Conn has none, and crypto/tls panics on it; that panic becomes
// ErrNoExporter.
func stateExporter(state *tls.ConnectionState) Exporter {
	return func(label string, context []byte, length int) (out []byte, err error) {
		defer func() {
			if recover() != nil {
				out, err = nil, ErrNoExporter
			}
		}()
		return state.ExportKeyingMaterial(label, context, length)
	}
}

// NewConnectionFromExporter returns the Connection for an established TLS 1.3
// connection that is known by its exporter. It calls the exporter before it
// returns and does not keep it. The caller vouches that the handshake is complete.
//
// It checks cfg first, and then params. For a wrong Config it returns, in the order
// of the checks, ErrInvalidRole, ErrNoSchemes, ErrUnsupportedScheme, or
// ErrMessageTooLarge if the list of schemes is too long. For a connection that
// cannot be used it returns, in this order, ErrNotTLS13, ErrNoExporter if the
// exporter is nil, ErrUnsupportedCipherSuite, or ErrNoExporter if the exporter
// fails or returns a wrong number of bytes.
func NewConnectionFromExporter(params ExporterParams, cfg Config) (*Connection, error) {
	if cfg.Role != RoleClient && cfg.Role != RoleServer {
		return nil, ErrInvalidRole
	}
	if len(cfg.Schemes) == 0 {
		return nil, ErrNoSchemes
	}
	for _, scheme := range cfg.Schemes {
		if !schemeSupported(scheme) {
			return nil, fmt.Errorf("%w: %v", ErrUnsupportedScheme, scheme)
		}
	}
	if len(cfg.Schemes) > maxSchemes {
		return nil, fmt.Errorf("%w: %d signature schemes", ErrMessageTooLarge, len(cfg.Schemes))
	}
	if params.Version != tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: %s", ErrNotTLS13, tls.VersionName(params.Version))
	}
	if params.Export == nil {
		return nil, ErrNoExporter
	}
	hash, err := authenticatorHash(params.CipherSuite)
	if err != nil {
		return nil, err
	}

	c := &Connection{
		role:     cfg.Role,
		schemes:  slices.Clone(cfg.Schemes),
		hash:     hash,
		contexts: make(map[[sha256.Size]byte]struct{}),
	}
	for _, value := range []struct {
		label string
		dst   *[]byte
	}{
		{labelClientHandshakeContext, &c.client.handshakeContext},
		{labelClientFinishedKey, &c.client.finishedKey},
		{labelServerHandshakeContext, &c.server.handshakeContext},
		{labelServerFinishedKey, &c.server.finishedKey},
	} {
		// RFC 9261 section 5.1: the context_value is empty and the length is the
		// output length of the authenticator hash.
		out, err := params.Export(value.label, []byte{}, hash.Size())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNoExporter, err)
		}
		if len(out) != hash.Size() {
			return nil, fmt.Errorf("%w: exporter returned %d bytes, want %d", ErrNoExporter, len(out), hash.Size())
		}
		*value.dst = slices.Clone(out)
	}
	return c, nil
}

// authenticatorHash returns the hash of the cipher suite, which RFC 9261 section
// 5.1 calls the authenticator hash. The suites are the five of RFC 8446 appendix
// B.4. crypto/tls does not have the CCM suites, but another TLS library can.
func authenticatorHash(suite uint16) (crypto.Hash, error) {
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256,
		suiteAES128CCMSHA256, suiteAES128CCM8SHA256:
		return crypto.SHA256, nil
	case tls.TLS_AES_256_GCM_SHA384:
		return crypto.SHA384, nil
	default:
		return 0, fmt.Errorf("%w: %s", ErrUnsupportedCipherSuite, tls.CipherSuiteName(suite))
	}
}

// keys returns the exporter values for authenticators sent by role.
func (c *Connection) keys(role Role) *authenticatorKeys {
	if role == RoleClient {
		return &c.client
	}
	return &c.server
}

// transcript returns Hash(Handshake Context || messages), the hashed
// authenticator transcript of RFC 9261 sections 5.2.2, 5.2.3 and 6, for an
// authenticator sent by role.
func (c *Connection) transcript(role Role, messages ...[]byte) []byte {
	h := c.hash.New()
	h.Write(c.keys(role).handshakeContext)
	for _, message := range messages {
		h.Write(message)
	}
	return h.Sum(nil)
}

// finished returns HMAC(Finished MAC Key, transcript), the Finished value of RFC
// 9261 sections 5.2.3 and 6, for an authenticator sent by role.
func (c *Connection) finished(role Role, transcript []byte) []byte {
	mac := hmac.New(c.hash.New, c.keys(role).finishedKey)
	mac.Write(transcript)
	return mac.Sum(nil)
}

// useContext records that a request context is used on this connection. RFC 9261
// section 4 makes a context unique across the requests of both directions, and
// section 5.2 forbids a second authenticator for it.
func (c *Connection) useContext(context []byte) error {
	key := sha256.Sum256(context)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, used := c.contexts[key]; used {
		return ErrContextReused
	}
	if len(c.contexts) >= MaxContexts {
		return ErrTooManyRequests
	}
	c.contexts[key] = struct{}{}
	return nil
}

// releaseContext forgets a context for which no authenticator was made.
func (c *Connection) releaseContext(context []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.contexts, sha256.Sum256(context))
}
