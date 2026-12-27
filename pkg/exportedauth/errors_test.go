// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file hold the documented order of the checks: in most rows
// several things are wrong, and the error is that of the first check. They also
// hold the documented limits and the conditions that need a special state.

const p384 = tls.ECDSAWithP384AndSHA384

// fixedSigner returns the same octets as the signature of every message.
type fixedSigner struct {
	crypto.Signer
	signature []byte
}

func (s fixedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return s.signature, nil
}

// hookSigner calls during before it signs.
type hookSigner struct {
	crypto.Signer
	during func()
}

func (s hookSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.during()
	return s.Signer.Sign(random, digest, opts)
}

// mustNotValidate is a ValidateFunc for an authenticator that fails a check.
func mustNotValidate(t testing.TB) ValidateFunc {
	return func([]*x509.Certificate) error {
		t.Error("callback called")
		return nil
	}
}

// The documentation states these values as numbers. The other tests take both
// sides of a limit from its constant, so they do not hold its value.
func TestDocumentedLimits(t *testing.T) {
	for _, test := range []struct {
		name      string
		got, want int
	}{
		{"schemes of a Config", maxSchemes, 256},
		{"contexts of a Connection", MaxContexts, 16384},
		{"octets of a request", MaxRequestSize, 65536},
		{"octets of an authenticator", MaxAuthenticatorSize, 262144},
		{"octets of a request context", contextSize, 32},
		{"bits of an RSA key", maxRSABits, 8192},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, test.got)
		})
	}
}

func TestNewConnectionFromExporter_OrderOfChecks(t *testing.T) {
	failing := func(string, []byte, int) ([]byte, error) { return nil, io.ErrUnexpectedEOF }
	long := slices.Repeat([]tls.SignatureScheme{p256}, maxSchemes+1)
	longUnsupported := append(slices.Clone(long), tls.PKCS1WithSHA256)
	allowed := []tls.SignatureScheme{p256}
	const badSuite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256

	// Each row corrects what the row before it reports.
	for _, test := range []struct {
		name   string
		cfg    Config
		params ExporterParams
		want   error
	}{
		{"role", Config{Role: 3}, ExporterParams{}, ErrInvalidRole},
		{"no schemes", Config{Role: RoleClient}, ExporterParams{}, ErrNoSchemes},
		{"unsupported scheme", Config{RoleClient, longUnsupported}, ExporterParams{}, ErrUnsupportedScheme},
		{"too many schemes", Config{RoleClient, long}, ExporterParams{}, ErrMessageTooLarge},
		{"version", Config{RoleClient, allowed}, ExporterParams{Version: tls.VersionTLS12, CipherSuite: badSuite}, ErrNotTLS13},
		{"nil exporter", Config{RoleClient, allowed}, ExporterParams{Version: tls.VersionTLS13, CipherSuite: badSuite}, ErrNoExporter},
		{"cipher suite", Config{RoleClient, allowed}, ExporterParams{tls.VersionTLS13, badSuite, failing}, ErrUnsupportedCipherSuite},
		{"exporter", Config{RoleClient, allowed}, ExporterParams{tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256, failing}, ErrNoExporter},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, err := NewConnectionFromExporter(test.params, test.cfg)
			require.ErrorIs(t, err, test.want)
			assert.Nil(t, conn)
		})
	}
}

func TestNewConnectionFromExporter_Limits(t *testing.T) {
	params := ExporterParams{
		Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		Export: func(_ string, _ []byte, length int) ([]byte, error) { return make([]byte, length), nil },
	}
	cfg := Config{Role: RoleClient, Schemes: slices.Repeat([]tls.SignatureScheme{p256}, maxSchemes)}
	_, err := NewConnectionFromExporter(params, cfg)
	require.NoError(t, err)

	params.Export = func(_ string, _ []byte, length int) ([]byte, error) { return make([]byte, length+1), nil }
	_, err = NewConnectionFromExporter(params, cfg)
	require.ErrorIs(t, err, ErrNoExporter)
}

func TestNewConnection_OrderOfChecks(t *testing.T) {
	allowed := []tls.SignatureScheme{p256}
	for _, test := range []struct {
		name  string
		state *tls.ConnectionState
		cfg   Config
		want  error
	}{
		{"nil state", nil, Config{}, ErrNoExporter},
		{"handshake", &tls.ConnectionState{}, Config{}, ErrHandshakeIncomplete},
		{"config", &tls.ConnectionState{HandshakeComplete: true}, Config{}, ErrInvalidRole},
		{"version", &tls.ConnectionState{HandshakeComplete: true}, Config{RoleClient, allowed}, ErrNotTLS13},
		{"cipher suite", &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}, Config{RoleClient, allowed}, ErrUnsupportedCipherSuite},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewConnection(test.state, test.cfg)
			require.ErrorIs(t, err, test.want)
		})
	}
}

// A tls.Config that allows renegotiation takes the exporter away, also on a TLS
// 1.3 connection.
func TestNewConnection_RenegotiationAllowed(t *testing.T) {
	id := newIdentity(t, p256)
	leaf, err := x509.ParseCertificate(id.chain[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	clientPipe, serverPipe := net.Pipe()
	t.Cleanup(func() {
		_ = clientPipe.Close()
		_ = serverPipe.Close()
	})
	client := tls.Client(clientPipe, &tls.Config{
		RootCAs: roots, ServerName: testServerName, MinVersion: tls.VersionTLS13,
		Renegotiation: tls.RenegotiateOnceAsClient,
	})
	server := tls.Server(serverPipe, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: id.chain, PrivateKey: id.signer}},
		MinVersion:   tls.VersionTLS13, SessionTicketsDisabled: true,
	})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	require.NoError(t, client.Handshake())
	require.NoError(t, <-done)

	state := client.ConnectionState()
	require.Equal(t, uint16(tls.VersionTLS13), state.Version)
	_, err = NewConnection(&state, Config{Role: RoleClient, Schemes: []tls.SignatureScheme{p256}})
	require.ErrorIs(t, err, ErrNoExporter)
}

// The limit counts the requests of both directions, and a request that is only
// read does not count. The errors of the caller's arguments come before those of
// the context, and a used context comes before the limit.
func TestContextErrors_AtLimit(t *testing.T) {
	id := newIdentity(t, p256)
	other := newIdentity(t, p384)
	client, server := pair(t, id, p256)

	_, answered := request(t, client, server)
	_, err := answered.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, open := request(t, client, server)

	var local *Request
	for range MaxContexts - 1 {
		local, err = server.NewRequest(RequestOptions{})
		require.NoError(t, err)
	}
	// The client breaks the rule and takes the context of a server request.
	stolen, err := client.newRequest(local.Context(), RequestOptions{})
	require.NoError(t, err)
	sameAsLocal, err := server.ParseRequest(stolen.Bytes())
	require.NoError(t, err)

	_, err = server.NewRequest(RequestOptions{})
	require.ErrorIs(t, err, ErrTooManyRequests)
	_, err = server.NewRequest(RequestOptions{ServerName: testServerName})
	require.ErrorIs(t, err, ErrInvalidServerName)

	for _, test := range []struct {
		name string
		peer *PeerRequest
		want error
	}{
		{"answered", answered, ErrContextReused},
		{"context of a local request", sameAsLocal, ErrContextReused},
		{"open", open, ErrTooManyRequests},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The context is checked before the key signs.
			_, err := test.peer.Authenticate(id.chain, failingSigner{id.signer})
			require.ErrorIs(t, err, test.want)
			_, err = test.peer.Decline()
			require.ErrorIs(t, err, test.want)
			_, err = test.peer.Authenticate(other.chain, other.signer)
			require.ErrorIs(t, err, ErrNoCommonScheme)
		})
	}
}

func TestAuthenticate_OrderOfChecks(t *testing.T) {
	id := newIdentity(t, p256)
	other := newIdentity(t, p384)
	noUsage := newIdentityWithUsage(t, other.signer, x509.KeyUsageKeyAgreement)
	client, server := pair(t, id, p256)
	_, peerReq := request(t, client, server)
	_, err := peerReq.Decline()
	require.NoError(t, err)

	// The context is used in every row, and each row corrects what the row
	// before it reports.
	for _, test := range []struct {
		name   string
		chain  [][]byte
		signer crypto.Signer
		want   error
	}{
		{"no certificates", nil, nil, ErrNoCertificates},
		{"no signer", noUsage.chain, nil, ErrNoSigner},
		{"certificate", noUsage.chain, newSigner(t, p384), ErrInvalidCertificate},
		{"key", other.chain, newSigner(t, p384), ErrKeyMismatch},
		{"scheme", other.chain, other.signer, ErrNoCommonScheme},
		{"context", id.chain, id.signer, ErrContextReused},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := peerReq.Authenticate(test.chain, test.signer)
			require.ErrorIs(t, err, test.want)
		})
	}
}

// A certificate with a key of a type that Go does not know.
func TestAuthenticate_UnknownKeyType(t *testing.T) {
	id := newIdentity(t, tls.Ed25519)
	// The identifier of Ed25519 becomes that of Ed448 (RFC 8410 section 3).
	der := bytes.ReplaceAll(id.chain[0], []byte{6, 3, 0x2b, 0x65, 0x70}, []byte{6, 3, 0x2b, 0x65, 0x71})
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Nil(t, certificate.PublicKey)

	client, server := pair(t, newIdentity(t, p256), tls.Ed25519)
	_, peerReq := request(t, client, server)
	_, err = peerReq.Authenticate([][]byte{der}, id.signer)
	require.ErrorIs(t, err, ErrKeyMismatch)
}

// While one call makes the answer, another one is refused.
func TestAuthenticate_AnswerInProgress(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)

	called := false
	auth, err := peerReq.Authenticate(id.chain, hookSigner{id.signer, func() {
		called = true
		_, err := peerReq.Authenticate(id.chain, id.signer)
		assert.ErrorIs(t, err, ErrContextReused)
		_, err = peerReq.Decline()
		assert.ErrorIs(t, err, ErrContextReused)
	}})
	require.NoError(t, err)
	require.True(t, called)
	_, err = req.Verify(auth, accept)
	require.NoError(t, err)
}

func TestAuthenticate_SizeLimits(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	answer := func(chain [][]byte, signatureSize int) (*Request, []byte, error) {
		req, peerReq := request(t, client, server)
		auth, err := peerReq.Authenticate(chain, fixedSigner{id.signer, make([]byte, signatureSize)})
		return req, auth, err
	}

	t.Run("signature", func(t *testing.T) {
		_, _, err := answer(id.chain, 65535)
		require.NoError(t, err)
		_, _, err = answer(id.chain, 65536)
		require.ErrorIs(t, err, ErrMessageTooLarge)
	})
	t.Run("authenticator", func(t *testing.T) {
		// The signature fills what the chain leaves.
		chain := slices.Repeat(id.chain, (MaxAuthenticatorSize-30000)/(len(id.chain[0])+5))
		_, auth, err := answer(chain, 0)
		require.NoError(t, err)
		rest := MaxAuthenticatorSize - len(auth)

		req, auth, err := answer(chain, rest)
		require.NoError(t, err)
		require.Len(t, auth, MaxAuthenticatorSize)
		// Verify reads this size: it gets as far as the signature.
		_, err = req.Verify(auth, mustNotValidate(t))
		require.ErrorIs(t, err, ErrInvalidSignature)

		_, _, err = answer(chain, rest+1)
		require.ErrorIs(t, err, ErrMessageTooLarge)
	})
}

func TestParseRequest_OrderOfChecks(t *testing.T) {
	client, server := pair(t, newIdentity(t, p256), p256)
	// sized returns a well-formed request of exactly size octets.
	sized := func(messageType uint8, size int) []byte {
		const padding = 65516
		context := make([]byte, size-padding-19)
		out := make([]byte, 0, size)
		out = append(out, messageType, 0, byte((size-4)>>8), byte((size-4)&0xff), byte(len(context)))
		out = append(out, context...)
		extensions := 8 + 4 + padding
		out = append(out, byte(extensions>>8), byte(extensions&0xff))
		out = append(out, 0, 13, 0, 4, 0, 2, 4, 3) // signature_algorithms
		out = append(out, 0xfe, 0, byte(padding>>8), byte(padding&0xff))
		out = append(out, make([]byte, padding)...)
		require.Len(t, out, size)
		return out
	}
	for _, reader := range []*Connection{client, server} {
		own, peer := requestType(reader.role), requestType(reader.role.peer())
		for _, test := range []struct {
			name string
			data []byte
			want error
		}{
			{"largest", sized(peer, MaxRequestSize), nil},
			{"too large", sized(peer, MaxRequestSize+1), ErrMessageTooLarge},
			{"too large and of the same role", sized(own, MaxRequestSize+1), ErrMessageTooLarge},
			{"same role and malformed", []byte{own}, ErrWrongRole},
			{"malformed", []byte{peer}, ErrMalformedMessage},
		} {
			t.Run(reader.role.String()+"/"+test.name, func(t *testing.T) {
				_, err := reader.ParseRequest(test.data)
				require.ErrorIs(t, err, test.want)
			})
		}
	}
}

func TestVerify_OrderOfChecks(t *testing.T) {
	id := newIdentity(t, p256)
	noUsage := newIdentityWithUsage(t, id.signer, x509.KeyUsageKeyAgreement)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	otherContext := bytes.Repeat([]byte{7}, contextSize)

	// forge makes an authenticator with a wrong signature and a right Finished
	// value.
	forge := func(context []byte, scheme tls.SignatureScheme, chain [][]byte) []byte {
		certificate, err := marshalCertificate(context, chain)
		require.NoError(t, err)
		verify, err := marshalCertificateVerify(scheme, []byte("not a signature"))
		require.NoError(t, err)
		return refinish(t, server, RoleServer, req.message, slices.Concat(certificate, verify, []byte{typeFinished, 0, 0, 0}))
	}
	badFinished := func(auth []byte) []byte {
		auth[len(auth)-1] ^= 1
		return auth
	}
	allWrong := badFinished(forge(otherContext, p384, noUsage.chain))

	// Each row corrects what the row before it reports.
	for _, test := range []struct {
		name string
		auth []byte
		want error
	}{
		{"size", append(slices.Clone(allWrong), make([]byte, MaxAuthenticatorSize)...), ErrMessageTooLarge},
		{"encoding", append(slices.Clone(allWrong), 0), ErrMalformedMessage},
		{"context", allWrong, ErrContextMismatch},
		{"scheme", badFinished(forge(req.context, p384, noUsage.chain)), ErrSchemeNotAllowed},
		{"Finished", badFinished(forge(req.context, p256, noUsage.chain)), ErrFinishedMismatch},
		{"certificate", forge(req.context, p256, noUsage.chain), ErrInvalidCertificate},
		{"signature", forge(req.context, p256, id.chain), ErrInvalidSignature},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := req.Verify(test.auth, nil)
			require.ErrorIs(t, err, ErrNoValidator)
			_, err = req.Verify(test.auth, mustNotValidate(t))
			require.ErrorIs(t, err, test.want)
		})
	}

	// None of them was an answer.
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.NoError(t, err)
}

// After the answer, only a missing callback comes before ErrAlreadyAnswered,
// whatever the authenticator is.
func TestVerify_AfterTheAnswer(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	authenticate := func(p *PeerRequest) ([]byte, error) { return p.Authenticate(id.chain, id.signer) }

	for _, test := range []struct {
		name     string
		answer   func(*PeerRequest) ([]byte, error)
		validate ValidateFunc
		want     error
	}{
		{"identity", authenticate, accept, nil},
		{"rejected", authenticate, func([]*x509.Certificate) error { return errors.New("no") }, ErrCertificateRejected},
		{"declined", (*PeerRequest).Decline, accept, ErrPeerDeclined},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, peerReq := request(t, client, server)
			auth, err := test.answer(peerReq)
			require.NoError(t, err)
			_, err = req.Verify(auth, test.validate)
			require.ErrorIs(t, err, test.want)

			for _, later := range [][]byte{auth, nil, make([]byte, MaxAuthenticatorSize+1)} {
				_, err = req.Verify(later, mustNotValidate(t))
				require.ErrorIs(t, err, ErrAlreadyAnswered)
				_, err = req.Verify(later, nil)
				require.ErrorIs(t, err, ErrNoValidator)
			}
		})
	}
}

// The request is closed before the callback is called.
func TestVerify_ClosedDuringCallback(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)

	called := false
	_, err = req.Verify(auth, func([]*x509.Certificate) error {
		called = true
		_, err := req.Verify(auth, mustNotValidate(t))
		assert.ErrorIs(t, err, ErrAlreadyAnswered)
		return nil
	})
	require.NoError(t, err)
	require.True(t, called)
}

// The Finished value covers the request. An empty authenticator has no context,
// so for another request it is the Finished value that is wrong.
func TestVerify_FinishedCoversRequest(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)

	t.Run("empty for another request", func(t *testing.T) {
		req, _ := request(t, client, server)
		_, otherPeerReq := request(t, client, server)
		empty, err := otherPeerReq.Decline()
		require.NoError(t, err)
		_, err = req.Verify(empty, mustNotValidate(t))
		require.ErrorIs(t, err, ErrFinishedMismatch)
	})

	for name, answer := range map[string]func(*PeerRequest) ([]byte, error){
		"changed request":           func(p *PeerRequest) ([]byte, error) { return p.Authenticate(id.chain, id.signer) },
		"changed request, declined": (*PeerRequest).Decline,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := client.NewRequest(RequestOptions{ServerName: "a.example"})
			require.NoError(t, err)
			changed := bytes.Replace(req.Bytes(), []byte("a.example"), []byte("b.example"), 1)
			peerReq, err := server.ParseRequest(changed)
			require.NoError(t, err)
			require.Equal(t, "b.example", peerReq.ServerName())
			auth, err := answer(peerReq)
			require.NoError(t, err)
			_, err = req.Verify(auth, mustNotValidate(t))
			require.ErrorIs(t, err, ErrFinishedMismatch)
		})
	}
}

// AuthenticatorContext checks the size and then the encoding, and nothing else.
func TestAuthenticatorContext_Checks(t *testing.T) {
	certificate, err := marshalCertificate([]byte{7}, [][]byte{{1, 2, 3}})
	require.NoError(t, err)
	verify, err := marshalCertificateVerify(0xfe00, nil)
	require.NoError(t, err)
	forged := slices.Concat(certificate, verify, []byte{typeFinished, 0, 0, 0})

	context, err := AuthenticatorContext(forged)
	require.NoError(t, err)
	assert.Equal(t, []byte{7}, context)
	_, err = AuthenticatorContext(append(forged, 0))
	require.ErrorIs(t, err, ErrMalformedMessage)
}
