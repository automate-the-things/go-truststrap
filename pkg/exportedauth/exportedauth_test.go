// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testServerName = "peer.example"

// identity is a certificate chain and the key of its first certificate.
type identity struct {
	chain  [][]byte
	signer crypto.Signer
}

// testRSAKey is shared because making an RSA key is slow.
var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func newSigner(t testing.TB, scheme tls.SignatureScheme) crypto.Signer {
	t.Helper()
	var signer crypto.Signer
	var err error
	switch scheme {
	case tls.ECDSAWithP256AndSHA256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case tls.ECDSAWithP384AndSHA384:
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case tls.ECDSAWithP521AndSHA512:
		signer, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case tls.Ed25519:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
		signer, err = testRSAKey()
	case tls.MLDSA44:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case tls.MLDSA65:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case tls.MLDSA87:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("no key for scheme %v", scheme)
	}
	require.NoError(t, err)
	return signer
}

func newIdentityWithUsage(t testing.TB, signer crypto.Signer, usage x509.KeyUsage) identity {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: testServerName},
		DNSNames:              []string{testServerName},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              usage,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	require.NoError(t, err)
	return identity{chain: [][]byte{der}, signer: signer}
}

func newIdentity(t testing.TB, scheme tls.SignatureScheme) identity {
	t.Helper()
	return newIdentityWithUsage(t, newSigner(t, scheme), x509.KeyUsageDigitalSignature)
}

// tlsStates makes a crypto/tls connection and returns the state of both ends.
func tlsStates(t testing.TB, id identity, version uint16) (client, server tls.ConnectionState) {
	t.Helper()
	leaf, err := x509.ParseCertificate(id.chain[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	clientPipe, serverPipe := net.Pipe()
	clientConn := tls.Client(clientPipe, &tls.Config{
		RootCAs: roots, ServerName: testServerName, MinVersion: version, MaxVersion: version,
	})
	serverConn := tls.Server(serverPipe, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: id.chain, PrivateKey: id.signer}},
		MinVersion:   version, MaxVersion: version,
		SessionTicketsDisabled: true,
	})
	t.Cleanup(func() {
		_ = clientPipe.Close()
		_ = serverPipe.Close()
	})
	done := make(chan error, 1)
	go func() { done <- serverConn.Handshake() }()
	require.NoError(t, clientConn.Handshake())
	require.NoError(t, <-done)
	return clientConn.ConnectionState(), serverConn.ConnectionState()
}

// pair makes one TLS 1.3 connection and returns both ends of it.
func pair(t testing.TB, id identity, schemes ...tls.SignatureScheme) (client, server *Connection) {
	t.Helper()
	clientState, serverState := tlsStates(t, id, tls.VersionTLS13)
	client, err := NewConnection(&clientState, Config{Role: RoleClient, Schemes: schemes})
	require.NoError(t, err)
	server, err = NewConnection(&serverState, Config{Role: RoleServer, Schemes: schemes})
	require.NoError(t, err)
	return client, server
}

func accept([]*x509.Certificate) error { return nil }

func request(t testing.TB, from, to *Connection) (*Request, *PeerRequest) {
	t.Helper()
	req, err := from.NewRequest(RequestOptions{})
	require.NoError(t, err)
	peerReq, err := to.ParseRequest(req.Bytes())
	require.NoError(t, err)
	require.Equal(t, req.Context(), peerReq.Context())
	return req, peerReq
}

const p256 = tls.ECDSAWithP256AndSHA256

// Acceptance 1.
func TestVerify_OtherConnectionRefused(t *testing.T) {
	id := newIdentity(t, p256)
	context := bytes.Repeat([]byte{7}, contextSize)

	for _, requester := range []Role{RoleClient, RoleServer} {
		t.Run(requester.String(), func(t *testing.T) {
			client1, server1 := pair(t, id, p256)
			client2, server2 := pair(t, id, p256)
			from1, to1, from2, to2 := client1, server1, client2, server2
			if requester == RoleServer {
				from1, to1, from2, to2 = server1, client1, server2, client2
			}
			// The same request bytes on both connections: only the exporter
			// values differ.
			req1, err := from1.newRequest(context, RequestOptions{})
			require.NoError(t, err)
			req2, err := from2.newRequest(context, RequestOptions{})
			require.NoError(t, err)
			require.Equal(t, req1.Bytes(), req2.Bytes())

			peer1, err := to1.ParseRequest(req1.Bytes())
			require.NoError(t, err)
			auth, err := peer1.Authenticate(id.chain, id.signer)
			require.NoError(t, err)
			_, err = req2.Verify(auth, accept)
			require.ErrorIs(t, err, ErrFinishedMismatch)

			peer2, err := to2.ParseRequest(req2.Bytes())
			require.NoError(t, err)
			empty, err := peer2.Decline()
			require.NoError(t, err)
			_, err = req1.Verify(empty, accept)
			require.ErrorIs(t, err, ErrFinishedMismatch)

			// The refused messages did not answer the requests.
			_, err = req1.Verify(auth, accept)
			require.NoError(t, err)
		})
	}
}

// Acceptance 1 and 2: the signature alone is bound too, not only the Finished
// value.
func TestVerify_SignatureIsBoundToConnection(t *testing.T) {
	id := newIdentity(t, p256)
	client1, server1 := pair(t, id, p256)
	client2, server2 := pair(t, id, p256)
	context := bytes.Repeat([]byte{7}, contextSize)
	req1, err := client1.newRequest(context, RequestOptions{})
	require.NoError(t, err)
	req2, err := client2.newRequest(context, RequestOptions{})
	require.NoError(t, err)
	peer1, err := server1.ParseRequest(req1.Bytes())
	require.NoError(t, err)
	auth, err := peer1.Authenticate(id.chain, id.signer)
	require.NoError(t, err)

	// A relay that is the TLS server of connection 2 can compute its Finished.
	forged := refinish(t, server2, RoleServer, req2.message, auth)
	_, err = req2.Verify(forged, accept)
	require.ErrorIs(t, err, ErrInvalidSignature)
}

// refinish replaces the Finished message of auth with the right one for conn.
func refinish(t testing.TB, conn *Connection, sender Role, request, auth []byte) []byte {
	t.Helper()
	m, err := parseAuthenticator(auth)
	require.NoError(t, err)
	finished, err := marshalFinished(conn.finished(sender, conn.transcript(sender, request, m.certificate, m.certificateVerify)))
	require.NoError(t, err)
	return slices.Concat(m.certificate, m.certificateVerify, finished)
}

// Acceptance 2.
func TestVerify_OtherRoleRefused(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)

	// The server makes an authenticator for the request of the client as if it
	// were the client of the same connection.
	impostor := &Connection{
		role: RoleServer, schemes: server.schemes, hash: server.hash,
		client: server.server, server: server.client, // swapped
		contexts: make(map[[32]byte]struct{}),
	}
	req, _ := request(t, client, server)
	peerReq, err := impostor.ParseRequest(req.Bytes())
	require.NoError(t, err)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.ErrorIs(t, err, ErrFinishedMismatch)

	// An authenticator of the client does not answer a request of the client.
	serverReq, clientPeerReq := request(t, server, client)
	auth, err = clientPeerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.ErrorIs(t, err, ErrContextMismatch)
	_, err = serverReq.Verify(auth, accept)
	require.NoError(t, err)
}

// Acceptance 2: a request that is sent back to its maker is refused.
func TestParseRequest_SameRoleRefused(t *testing.T) {
	client, server := pair(t, newIdentity(t, p256), p256)
	for _, conn := range []*Connection{client, server} {
		req, err := conn.NewRequest(RequestOptions{})
		require.NoError(t, err)
		_, err = conn.ParseRequest(req.Bytes())
		require.ErrorIs(t, err, ErrWrongRole)
	}
}

// Acceptance 3.
func TestNewRequest_FreshContext(t *testing.T) {
	client, server := pair(t, newIdentity(t, p256), p256)
	seen := make(map[string]struct{})
	for range 500 {
		for _, conn := range []*Connection{client, server} {
			req, err := conn.NewRequest(RequestOptions{})
			require.NoError(t, err)
			require.Len(t, req.Context(), contextSize)
			seen[string(req.Context())] = struct{}{}
		}
	}
	assert.Len(t, seen, 1000)
}

// Acceptance 3.
func TestContext_NeverUsedTwice(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)

	_, err := client.newRequest(req.context, RequestOptions{})
	require.ErrorIs(t, err, ErrContextReused)

	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.ErrorIs(t, err, ErrAlreadyAnswered)

	// The answering side makes no second authenticator, also when it reads the
	// request again.
	again, err := server.ParseRequest(req.Bytes())
	require.NoError(t, err)
	_, err = again.Authenticate(id.chain, id.signer)
	require.ErrorIs(t, err, ErrContextReused)
	_, err = again.Decline()
	require.ErrorIs(t, err, ErrContextReused)

	// A context of one direction is not usable in the other (RFC 9261 section 4).
	_, err = server.newRequest(req.context, RequestOptions{})
	require.ErrorIs(t, err, ErrContextReused)
}

// Acceptance 3: two answers at the same time. Each is authentic and different.
func TestVerify_ConcurrentAnswers(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, _ := request(t, client, server)

	const answers = 16
	auths := make([][]byte, answers)
	for i := range auths {
		// A peer that breaks the rule: it forgets the contexts it answered.
		server.releaseContext(req.context)
		peerReq, err := server.ParseRequest(req.Bytes())
		require.NoError(t, err)
		if i%4 == 3 {
			auths[i], err = peerReq.Decline()
		} else {
			auths[i], err = peerReq.Authenticate(id.chain, id.signer)
		}
		require.NoError(t, err)
	}

	errs := make([]error, answers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range auths {
		wg.Go(func() {
			<-start
			_, errs[i] = req.Verify(auths[i], accept)
		})
	}
	close(start)
	wg.Wait()

	first := 0
	for _, err := range errs {
		if err == nil || errors.Is(err, ErrPeerDeclined) {
			first++
			continue
		}
		require.ErrorIs(t, err, ErrAlreadyAnswered)
	}
	assert.Equal(t, 1, first)
}

// A copy of a Request is the same request: it does not take a second answer.
func TestVerify_CopiedRequest(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)

	t.Run("identity", func(t *testing.T) {
		req, peerReq := request(t, client, server)
		duplicate := *req
		auth, err := peerReq.Authenticate(id.chain, id.signer)
		require.NoError(t, err)
		_, err = duplicate.Verify(auth, accept)
		require.NoError(t, err)
		_, err = req.Verify(auth, accept)
		require.ErrorIs(t, err, ErrAlreadyAnswered)
	})
	t.Run("decline", func(t *testing.T) {
		req, peerReq := request(t, client, server)
		duplicate := *req
		empty, err := peerReq.Decline()
		require.NoError(t, err)
		_, err = req.Verify(empty, accept)
		require.ErrorIs(t, err, ErrPeerDeclined)
		_, err = duplicate.Verify(empty, accept)
		require.ErrorIs(t, err, ErrAlreadyAnswered)
	})
}

// Acceptance 3: the answering side, at the same time.
func TestAuthenticate_Concurrent(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	_, peerReq := request(t, client, server)

	errs := make([]error, 16)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = peerReq.Authenticate(id.chain, id.signer) })
	}
	wg.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
			continue
		}
		require.ErrorIs(t, err, ErrContextReused)
	}
	assert.Equal(t, 1, made)
}

func TestContext_Limit(t *testing.T) {
	client, _ := pair(t, newIdentity(t, p256), p256)
	for range MaxContexts {
		_, err := client.NewRequest(RequestOptions{})
		require.NoError(t, err)
	}
	_, err := client.NewRequest(RequestOptions{})
	require.ErrorIs(t, err, ErrTooManyRequests)
}

// Acceptance 4: every scheme, both roles.
func TestRoundTrip_EverySupportedScheme(t *testing.T) {
	tlsID := newIdentity(t, p256)
	for _, scheme := range SupportedSchemes() {
		t.Run(scheme.String(), func(t *testing.T) {
			id := newIdentity(t, scheme)
			id.chain = append(id.chain, tlsID.chain[0]) // a second entry
			client, server := pair(t, tlsID, scheme)
			for _, ends := range [][2]*Connection{{client, server}, {server, client}} {
				req, peerReq := request(t, ends[0], ends[1])
				auth, err := peerReq.Authenticate(id.chain, id.signer)
				require.NoError(t, err)

				context, err := AuthenticatorContext(auth)
				require.NoError(t, err)
				assert.Equal(t, req.Context(), context)

				var validated []*x509.Certificate
				got, err := req.Verify(auth, func(chain []*x509.Certificate) error {
					validated = chain
					return nil
				})
				require.NoError(t, err)
				assert.Equal(t, scheme, got.Scheme)
				require.Len(t, got.Chain, 2)
				require.Len(t, validated, 2)
				for i := range id.chain {
					assert.Equal(t, id.chain[i], got.Chain[i].Raw)
					assert.Equal(t, id.chain[i], validated[i].Raw)
				}
			}
		})
	}
}

// Acceptance 4: the standard library of this Go version has ML-DSA, except under
// the Go Cryptographic Module v1.0.0.
func TestSupportedSchemes(t *testing.T) {
	schemes := SupportedSchemes()
	assert.Subset(t, schemes, classicalSchemes)
	for _, scheme := range mldsaSchemes {
		assert.Equal(t, mldsaAvailable(), slices.Contains(schemes, scheme))
	}
}

func TestNewConnection_UnsupportedScheme(t *testing.T) {
	state, _ := tlsStates(t, newIdentity(t, p256), tls.VersionTLS13)
	unsupported := []tls.SignatureScheme{
		tls.PKCS1WithSHA256, tls.PKCS1WithSHA1, tls.ECDSAWithSHA1,
		0x0808, // ed448
		0x0809, // rsa_pss_pss_sha256
		0xfe00, // private use
	}
	if !mldsaAvailable() {
		unsupported = append(unsupported, mldsaSchemes...)
	}
	for _, scheme := range unsupported {
		_, err := NewConnection(&state, Config{Role: RoleClient, Schemes: []tls.SignatureScheme{p256, scheme}})
		require.ErrorIs(t, err, ErrUnsupportedScheme, scheme)
	}
}

// Acceptance 4: the scheme is refused before the signature is checked. The
// signature here is garbage, so a check would give ErrInvalidSignature.
func TestVerify_SchemeOutsideListRefused(t *testing.T) {
	id := newIdentity(t, tls.ECDSAWithP384AndSHA384)
	client, server := pair(t, id, p256)
	req, _ := request(t, client, server)
	certificate, err := marshalCertificate(req.context, id.chain)
	require.NoError(t, err)

	for _, scheme := range []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.PKCS1WithSHA256, tls.MLDSA65, 0xfe00} {
		verify, err := marshalCertificateVerify(scheme, []byte("not a signature"))
		require.NoError(t, err)
		auth := refinish(t, server, RoleServer, req.message, slices.Concat(certificate, verify, []byte{typeFinished, 0, 0, 0}))
		_, err = req.Verify(auth, accept)
		require.ErrorIs(t, err, ErrSchemeNotAllowed)
		require.NotErrorIs(t, err, ErrInvalidSignature)
	}
}

func TestVerify_SchemeMustFitKey(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256, tls.ECDSAWithP384AndSHA384)
	req, _ := request(t, client, server)
	certificate, err := marshalCertificate(req.context, id.chain)
	require.NoError(t, err)
	content := signedContent(server.transcript(RoleServer, req.message, certificate))
	// A good signature of the P-256 key, but with SHA-384.
	signature, err := sign(id.signer, tls.ECDSAWithP384AndSHA384, content)
	require.NoError(t, err)
	verify, err := marshalCertificateVerify(tls.ECDSAWithP384AndSHA384, signature)
	require.NoError(t, err)
	auth := refinish(t, server, RoleServer, req.message, slices.Concat(certificate, verify, []byte{typeFinished, 0, 0, 0}))
	_, err = req.Verify(auth, accept)
	require.ErrorIs(t, err, ErrInvalidSignature)
}

// Acceptance 5: any changed octet of any of the three messages fails.
func TestVerify_ChangedMessageRefused(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)

	for i := range auth {
		changed := slices.Clone(auth)
		changed[i] ^= 1
		_, err := req.Verify(changed, accept)
		require.Error(t, err, "octet %d", i)
	}
	for _, changed := range [][]byte{nil, auth[:len(auth)-1], append(slices.Clone(auth), 0)} {
		_, err := req.Verify(changed, accept)
		require.ErrorIs(t, err, ErrMalformedMessage)
	}
	_, err = req.Verify(auth, accept)
	require.NoError(t, err)
}

// Acceptance 5: a peer that has the Finished key but not the private key cannot
// change the Certificate or the CertificateVerify message.
func TestVerify_ChangedMessageWithGoodFinishedRefused(t *testing.T) {
	id, other := newIdentity(t, p256), newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	m, err := parseAuthenticator(auth)
	require.NoError(t, err)
	finished := []byte{typeFinished, 0, 0, 0}

	t.Run("Certificate", func(t *testing.T) {
		certificate, err := marshalCertificate(req.context, other.chain)
		require.NoError(t, err)
		_, err = req.Verify(refinish(t, server, RoleServer, req.message, slices.Concat(certificate, m.certificateVerify, finished)), accept)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("added certificate", func(t *testing.T) {
		certificate, err := marshalCertificate(req.context, append(slices.Clone(id.chain), other.chain[0]))
		require.NoError(t, err)
		_, err = req.Verify(refinish(t, server, RoleServer, req.message, slices.Concat(certificate, m.certificateVerify, finished)), accept)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})
	t.Run("unparsable certificate", func(t *testing.T) {
		certificate, err := marshalCertificate(req.context, [][]byte{{1, 2, 3}})
		require.NoError(t, err)
		_, err = req.Verify(refinish(t, server, RoleServer, req.message, slices.Concat(certificate, m.certificateVerify, finished)), accept)
		require.ErrorIs(t, err, ErrInvalidCertificate)
	})
	t.Run("CertificateVerify", func(t *testing.T) {
		signature := slices.Clone(m.signature)
		signature[len(signature)-1] ^= 1
		verify, err := marshalCertificateVerify(m.scheme, signature)
		require.NoError(t, err)
		_, err = req.Verify(refinish(t, server, RoleServer, req.message, slices.Concat(m.certificate, verify, finished)), accept)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})
}

// Acceptance 6.
func TestNewConnection_NotTLS13(t *testing.T) {
	client, server := tlsStates(t, newIdentity(t, p256), tls.VersionTLS12)
	_, err := NewConnection(&client, Config{Role: RoleClient, Schemes: []tls.SignatureScheme{p256}})
	require.ErrorIs(t, err, ErrNotTLS13)
	_, err = NewConnection(&server, Config{Role: RoleServer, Schemes: []tls.SignatureScheme{p256}})
	require.ErrorIs(t, err, ErrNotTLS13)
}

// Acceptance 6.
func TestNewConnection_NoExporter(t *testing.T) {
	cfg := Config{Role: RoleClient, Schemes: []tls.SignatureScheme{p256}}

	_, err := NewConnection(nil, cfg)
	require.ErrorIs(t, err, ErrNoExporter)
	_, err = NewConnection(&tls.ConnectionState{}, cfg)
	require.ErrorIs(t, err, ErrHandshakeIncomplete)
	// A state that does not come from a connection.
	_, err = NewConnection(&tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true, CipherSuite: tls.TLS_AES_128_GCM_SHA256,
	}, cfg)
	require.ErrorIs(t, err, ErrNoExporter)

	params := ExporterParams{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	_, err = NewConnectionFromExporter(params, cfg)
	require.ErrorIs(t, err, ErrNoExporter)

	params.Export = func(string, []byte, int) ([]byte, error) { return nil, io.ErrUnexpectedEOF }
	_, err = NewConnectionFromExporter(params, cfg)
	require.ErrorIs(t, err, ErrNoExporter)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	params.Export = func(_ string, _ []byte, length int) ([]byte, error) { return make([]byte, length-1), nil }
	_, err = NewConnectionFromExporter(params, cfg)
	require.ErrorIs(t, err, ErrNoExporter)

	params.CipherSuite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	_, err = NewConnectionFromExporter(params, cfg)
	require.ErrorIs(t, err, ErrUnsupportedCipherSuite)
}

// The five cipher suites of TLS 1.3, by the exporter of another TLS library.
func TestNewConnectionFromExporter_CipherSuites(t *testing.T) {
	id := newIdentity(t, p256)
	for suite, size := range map[uint16]int{0x1301: 32, 0x1302: 48, 0x1303: 32, 0x1304: 32, 0x1305: 32} {
		t.Run(fmt.Sprintf("%#04x", suite), func(t *testing.T) {
			params := ExporterParams{
				Version: tls.VersionTLS13, CipherSuite: suite,
				Export: func(label string, _ []byte, length int) ([]byte, error) {
					assert.Equal(t, size, length)
					return bytes.Repeat([]byte{label[len("EXPORTER-")]}, length), nil
				},
			}
			client, err := NewConnectionFromExporter(params, Config{Role: RoleClient, Schemes: []tls.SignatureScheme{p256}})
			require.NoError(t, err)
			server, err := NewConnectionFromExporter(params, Config{Role: RoleServer, Schemes: []tls.SignatureScheme{p256}})
			require.NoError(t, err)
			req, peerReq := request(t, client, server)
			auth, err := peerReq.Authenticate(id.chain, id.signer)
			require.NoError(t, err)
			_, err = req.Verify(auth, accept)
			require.NoError(t, err)
		})
	}
}

func TestNewConnection_InvalidConfig(t *testing.T) {
	state, _ := tlsStates(t, newIdentity(t, p256), tls.VersionTLS13)
	_, err := NewConnection(&state, Config{Schemes: []tls.SignatureScheme{p256}})
	require.ErrorIs(t, err, ErrInvalidRole)
	_, err = NewConnection(&state, Config{Role: RoleClient})
	require.ErrorIs(t, err, ErrNoSchemes)
	_, err = NewConnection(&state, Config{Role: RoleClient, Schemes: slices.Repeat([]tls.SignatureScheme{p256}, maxSchemes+1)})
	require.ErrorIs(t, err, ErrMessageTooLarge)
	assert.Equal(t, "Role(0)", Role(0).String())
}

// Acceptance 7.
func TestVerify_Callback(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)

	got, err := req.Verify(auth, nil)
	require.ErrorIs(t, err, ErrNoValidator)
	require.Nil(t, got)

	// The callback is not called for an authenticator that fails a check.
	changed := slices.Clone(auth)
	changed[len(changed)-1] ^= 1
	_, err = req.Verify(changed, func([]*x509.Certificate) error {
		t.Error("callback called")
		return nil
	})
	require.ErrorIs(t, err, ErrFinishedMismatch)

	reason := errors.New("not trusted")
	got, err = req.Verify(auth, func([]*x509.Certificate) error { return reason })
	require.ErrorIs(t, err, ErrCertificateRejected)
	require.ErrorIs(t, err, reason)
	require.Nil(t, got)
	_, err = req.Verify(auth, accept)
	require.ErrorIs(t, err, ErrAlreadyAnswered)
}

// The caller may reuse its receive buffer after Verify: the identity, and what the
// callback kept, do not refer to it.
func TestVerify_IdentityDoesNotReferToInput(t *testing.T) {
	id := newIdentity(t, p256)
	issuer := newIdentity(t, p256)
	sent := [][]byte{id.chain[0], issuer.chain[0]}
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)
	auth, err := peerReq.Authenticate(sent, id.signer)
	require.NoError(t, err)

	var validated []*x509.Certificate
	got, err := req.Verify(auth, func(chain []*x509.Certificate) error {
		validated = chain
		return nil
	})
	require.NoError(t, err)
	for i := range auth {
		auth[i] = 0xff
	}

	for _, chain := range [][]*x509.Certificate{got.Chain, validated} {
		require.Len(t, chain, len(sent))
		for i, der := range sent {
			want, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			assert.Equal(t, der, chain[i].Raw)
			assert.Equal(t, want.RawSubjectPublicKeyInfo, chain[i].RawSubjectPublicKeyInfo)
			assert.Equal(t, want, chain[i])
		}
	}
}

func TestDecline(t *testing.T) {
	client, server := pair(t, newIdentity(t, p256), p256)
	for _, ends := range [][2]*Connection{{client, server}, {server, client}} {
		req, peerReq := request(t, ends[0], ends[1])
		empty, err := peerReq.Decline()
		require.NoError(t, err)
		context, err := AuthenticatorContext(empty)
		require.NoError(t, err)
		assert.Nil(t, context)

		changed := slices.Clone(empty)
		changed[len(changed)-1] ^= 1
		_, err = req.Verify(changed, accept)
		require.ErrorIs(t, err, ErrFinishedMismatch)
		_, err = req.Verify(empty, accept)
		require.ErrorIs(t, err, ErrPeerDeclined)
		_, err = req.Verify(empty, accept)
		require.ErrorIs(t, err, ErrAlreadyAnswered)
	}
}

// failingSigner has the public key of a real signer and never signs.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, io.ErrClosedPipe
}

func TestAuthenticate_Refusals(t *testing.T) {
	id := newIdentity(t, p256)
	client, server := pair(t, id, p256)
	req, peerReq := request(t, client, server)

	_, err := peerReq.Authenticate(nil, id.signer)
	require.ErrorIs(t, err, ErrNoCertificates)
	_, err = peerReq.Authenticate(id.chain, nil)
	require.ErrorIs(t, err, ErrNoSigner)
	_, err = peerReq.Authenticate([][]byte{{0}}, id.signer)
	require.ErrorIs(t, err, ErrInvalidCertificate)
	_, err = peerReq.Authenticate(id.chain, newSigner(t, p256))
	require.ErrorIs(t, err, ErrKeyMismatch)
	p384 := newIdentity(t, tls.ECDSAWithP384AndSHA384)
	_, err = peerReq.Authenticate(p384.chain, p384.signer)
	require.ErrorIs(t, err, ErrNoCommonScheme)
	noUsage := newIdentityWithUsage(t, id.signer, x509.KeyUsageKeyAgreement)
	_, err = peerReq.Authenticate(noUsage.chain, noUsage.signer)
	require.ErrorIs(t, err, ErrInvalidCertificate)
	_, err = peerReq.Authenticate(id.chain, failingSigner{id.signer})
	require.ErrorIs(t, err, ErrSigningFailed)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	_, err = peerReq.Authenticate(slices.Repeat(id.chain, MaxAuthenticatorSize/len(id.chain[0])+1), id.signer)
	require.ErrorIs(t, err, ErrMessageTooLarge)

	// None of the failures used the context.
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	_, err = req.Verify(auth, accept)
	require.NoError(t, err)
}

// The key usage of the certificate, in both directions. An extension without a
// bit allows nothing, and a certificate without the extension allows signatures.
func TestKeyUsage(t *testing.T) {
	signer := newSigner(t, p256)
	good := newIdentityWithUsage(t, signer, x509.KeyUsageDigitalSignature)
	extension := func(value ...byte) identity {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: value}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
		require.NoError(t, err)
		return identity{chain: [][]byte{der}, signer: signer}
	}
	for _, test := range []struct {
		name    string
		id      identity
		allowed bool
	}{
		{"no extension", newIdentityWithUsage(t, signer, 0), true},
		{"digitalSignature", good, true},
		{"keyAgreement", newIdentityWithUsage(t, signer, x509.KeyUsageKeyAgreement), false},
		{"no bits", extension(3, 1, 0), false},
		{"zero bits", extension(3, 2, 0, 0), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := pair(t, good, p256)
			req, peerReq := request(t, client, server)
			auth, err := peerReq.Authenticate(test.id.chain, signer)
			if test.allowed {
				require.NoError(t, err)
				_, err = req.Verify(auth, accept)
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidCertificate)

			// A peer that does not check: its signature and Finished are right.
			certificate, err := marshalCertificate(req.context, test.id.chain)
			require.NoError(t, err)
			signature, err := sign(signer, p256, signedContent(server.transcript(RoleServer, req.message, certificate)))
			require.NoError(t, err)
			verify, err := marshalCertificateVerify(p256, signature)
			require.NoError(t, err)
			auth = refinish(t, server, RoleServer, req.message, slices.Concat(certificate, verify, []byte{typeFinished, 0, 0, 0}))
			_, err = req.Verify(auth, accept)
			require.ErrorIs(t, err, ErrInvalidCertificate)
		})
	}
}

func TestSchemeFitsKey_RSASize(t *testing.T) {
	key := func(bits uint) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).SetBit(new(big.Int), int(bits-1), 1), E: 65537}
	}
	assert.False(t, schemeFitsKey(tls.PSSWithSHA512, key(1024)))
	assert.True(t, schemeFitsKey(tls.PSSWithSHA512, key(2048)))
	assert.True(t, schemeFitsKey(tls.PSSWithSHA256, key(maxRSABits)))
	assert.False(t, schemeFitsKey(tls.PSSWithSHA256, key(maxRSABits+1)))
}

func TestSelectScheme_LocalPreference(t *testing.T) {
	id := newIdentity(t, tls.PSSWithSHA256)
	clientState, serverState := tlsStates(t, newIdentity(t, p256), tls.VersionTLS13)
	client, err := NewConnection(&clientState, Config{Role: RoleClient,
		Schemes: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384}})
	require.NoError(t, err)
	server, err := NewConnection(&serverState, Config{Role: RoleServer,
		Schemes: []tls.SignatureScheme{tls.PSSWithSHA512, tls.PSSWithSHA384, tls.PSSWithSHA256}})
	require.NoError(t, err)
	req, peerReq := request(t, client, server)
	assert.Equal(t, []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384}, peerReq.Schemes())
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	require.NoError(t, err)
	got, err := req.Verify(auth, accept)
	require.NoError(t, err)
	assert.Equal(t, tls.PSSWithSHA384, got.Scheme)
}

func TestServerName(t *testing.T) {
	client, server := pair(t, newIdentity(t, p256), p256)
	req, err := client.NewRequest(RequestOptions{ServerName: "other.example"})
	require.NoError(t, err)
	peerReq, err := server.ParseRequest(req.Bytes())
	require.NoError(t, err)
	assert.Equal(t, "other.example", peerReq.ServerName())

	_, err = server.NewRequest(RequestOptions{ServerName: "other.example"})
	require.ErrorIs(t, err, ErrInvalidServerName)
	long := strings.Repeat("a", 63)
	for _, name := range []string{"localhost", "xn--e1afmkfd.example", "A-1.example", "1.example", long + ".example"} {
		req, err = client.NewRequest(RequestOptions{ServerName: name})
		require.NoError(t, err, name)
		peerReq, err = server.ParseRequest(req.Bytes())
		require.NoError(t, err, name)
		assert.Equal(t, name, peerReq.ServerName())
	}
	for _, name := range []string{
		"dot.example.", "192.0.2.1", "192.0.2.01", "2001:db8::1", "a b", "é.example", strings.Repeat("a", 254),
		"../peer", "a..example", ".example", ".", long + "a.example", "-a.example", "a-.example", "a_b.example",
		"*.example", "a/b", "a.example:443", "a\x00.example", strings.Repeat("a.", 126) + "aa",
	} {
		_, err = client.NewRequest(RequestOptions{ServerName: name})
		require.ErrorIs(t, err, ErrInvalidServerName, name)

		// The same name from a peer that does not check it.
		m := requestMessage{context: []byte{1}, schemes: []tls.SignatureScheme{p256}, serverName: name}
		message, err := m.marshal(RoleClient)
		require.NoError(t, err)
		_, err = server.ParseRequest(message)
		require.ErrorIs(t, err, ErrMalformedMessage, name)
	}
}

func TestParseRequest_Malformed(t *testing.T) {
	sigAlgs := []byte{0, 13, 0, 4, 0, 2, 4, 3}
	message := func(messageType uint8, extensions ...byte) []byte {
		body := append([]byte{1, 0xaa, byte(len(extensions) >> 8), byte(len(extensions))}, extensions...)
		return append([]byte{messageType, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	}
	good := message(typeClientCertificateRequest, sigAlgs...)
	_, err := parseRequest(good, RoleClient)
	require.NoError(t, err)

	// An extension that is not known is ignored.
	_, err = parseRequest(message(typeClientCertificateRequest, append([]byte{0xfe, 0, 0, 1, 9}, sigAlgs...)...), RoleClient)
	require.NoError(t, err)

	name := []byte{0, 0, 0, 6, 0, 4, 0, 0, 1, 'a'}
	for label, data := range map[string][]byte{
		"empty":               nil,
		"other type":          message(typeCertificate, sigAlgs...),
		"trailing octet":      append(slices.Clone(good), 0),
		"short":               good[:len(good)-1],
		"no extensions":       message(typeClientCertificateRequest),
		"no signature scheme": message(typeClientCertificateRequest, 0, 13, 0, 2, 0, 0),
		"odd scheme list":     message(typeClientCertificateRequest, 0, 13, 0, 5, 0, 3, 4, 3, 4),
		"extension too long":  message(typeClientCertificateRequest, 0, 13, 0, 9, 0, 2, 4, 3),
		"duplicate extension": message(typeClientCertificateRequest, append(slices.Clone(sigAlgs), sigAlgs...)...),
		"no name":             message(typeClientCertificateRequest, append([]byte{0, 0, 0, 0}, sigAlgs...)...),
		"name type":           message(typeClientCertificateRequest, append([]byte{0, 0, 0, 6, 0, 4, 1, 0, 1, 'a'}, sigAlgs...)...),
	} {
		_, err := parseRequest(data, RoleClient)
		require.ErrorIs(t, err, ErrMalformedMessage, label)
	}
	_, err = parseRequest(message(typeClientCertificateRequest, append(name, sigAlgs...)...), RoleClient)
	require.NoError(t, err)
	_, err = parseRequest(message(typeCertificateRequest, append(name, sigAlgs...)...), RoleServer)
	require.ErrorIs(t, err, ErrMalformedMessage)
	_, err = parseRequest(make([]byte, MaxRequestSize+1), RoleClient)
	require.ErrorIs(t, err, ErrMessageTooLarge)
}

func TestParseAuthenticator_Malformed(t *testing.T) {
	verify, err := marshalCertificateVerify(p256, []byte{1})
	require.NoError(t, err)
	finished, err := marshalFinished([]byte{2})
	require.NoError(t, err)
	certificate := func(list ...byte) []byte {
		body := append([]byte{1, 0xaa, 0, 0, byte(len(list))}, list...)
		return append([]byte{typeCertificate, 0, 0, byte(len(body))}, body...)
	}
	good := certificate(0, 0, 1, 9, 0, 0)
	_, err = parseAuthenticator(slices.Concat(good, verify, finished))
	require.NoError(t, err)

	for label, data := range map[string][]byte{
		"no certificate entries": slices.Concat(certificate(), verify, finished),
		"empty certificate":      slices.Concat(certificate(0, 0, 0, 0, 0), verify, finished),
		"unrequested extension":  slices.Concat(certificate(0, 0, 1, 9, 0, 4, 0, 5, 0, 0), verify, finished),
		"no CertificateVerify":   slices.Concat(good, finished),
		"no Finished":            slices.Concat(good, verify),
		"other order":            slices.Concat(verify, good, finished),
		"short verify":           slices.Concat(good, []byte{typeCertificateVerify, 0, 0, 1, 4}, finished),
	} {
		_, err := parseAuthenticator(data)
		require.ErrorIs(t, err, ErrMalformedMessage, label)
	}
	_, err = AuthenticatorContext(make([]byte, MaxAuthenticatorSize+1))
	require.ErrorIs(t, err, ErrMessageTooLarge)
}
