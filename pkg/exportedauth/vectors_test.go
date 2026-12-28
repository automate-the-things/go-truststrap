// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const vectorsPath = "testdata/vectors.json"

var updateVectors = flag.Bool("update-vectors", false, "write new vectors to "+vectorsPath)

// hexBytes is a byte string that JSON holds in hexadecimal.
type hexBytes []byte

func (h hexBytes) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }

func (h *hexBytes) UnmarshalText(text []byte) error {
	out, err := hex.DecodeString(string(text))
	*h = out
	return err
}

// vectorFile is the format of testdata/vectors.json. docs/exported-authenticator
// describes the fields.
type vectorFile struct {
	Description string   `json:"description"`
	Vectors     []vector `json:"vectors"`
}

type vector struct {
	Name              string `json:"name"`
	AuthenticatorRole string `json:"authenticator_role"`
	CipherSuite       uint16 `json:"cipher_suite"`

	ClientHandshakeContext hexBytes `json:"exporter_client_handshake_context"`
	ClientFinishedKey      hexBytes `json:"exporter_client_finished_key"`
	ServerHandshakeContext hexBytes `json:"exporter_server_handshake_context"`
	ServerFinishedKey      hexBytes `json:"exporter_server_finished_key"`

	RequestContext   hexBytes              `json:"request_context"`
	RequestSchemes   []tls.SignatureScheme `json:"request_signature_schemes"`
	RequestName      string                `json:"request_server_name"`
	CertificateChain []hexBytes            `json:"certificate_chain"`
	PrivateKey       hexBytes              `json:"private_key_pkcs8"`
	SignatureScheme  tls.SignatureScheme   `json:"signature_scheme"`
	Signature        hexBytes              `json:"signature"`

	Request            hexBytes `json:"expected_request"`
	SignedContent      hexBytes `json:"expected_signed_content"`
	Authenticator      hexBytes `json:"expected_authenticator"`
	EmptyAuthenticator hexBytes `json:"expected_empty_authenticator"`
}

func (v *vector) role() Role {
	if v.AuthenticatorRole == RoleClient.String() {
		return RoleClient
	}
	return RoleServer
}

func (v *vector) chain() [][]byte {
	chain := make([][]byte, 0, len(v.CertificateChain))
	for _, certificate := range v.CertificateChain {
		chain = append(chain, certificate)
	}
	return chain
}

// connection returns an endpoint of the connection of the vector.
func (v *vector) connection(t *testing.T, role Role) *Connection {
	t.Helper()
	conn, err := NewConnectionFromExporter(ExporterParams{
		Version:     tls.VersionTLS13,
		CipherSuite: v.CipherSuite,
		Export: func(label string, context []byte, _ int) ([]byte, error) {
			if len(context) != 0 {
				return nil, fmt.Errorf("context of %d bytes", len(context))
			}
			switch label {
			case "EXPORTER-client authenticator handshake context":
				return v.ClientHandshakeContext, nil
			case "EXPORTER-client authenticator finished key":
				return v.ClientFinishedKey, nil
			case "EXPORTER-server authenticator handshake context":
				return v.ServerHandshakeContext, nil
			case "EXPORTER-server authenticator finished key":
				return v.ServerFinishedKey, nil
			}
			return nil, fmt.Errorf("label %q", label)
		},
	}, Config{Role: role, Schemes: v.RequestSchemes})
	require.NoError(t, err)
	return conn
}

// recordingSigner keeps the message it signs. With a signature, it returns that
// one, so that the expected bytes are the same for a randomized scheme.
type recordingSigner struct {
	crypto.Signer
	signature []byte
	message   []byte
}

func (s *recordingSigner) SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.message = slices.Clone(message)
	if s.signature != nil {
		return s.signature, nil
	}
	signature, err := crypto.SignMessage(s.Signer, random, message, opts)
	s.signature = signature
	return signature, err
}

func readVectors(t *testing.T) []vector {
	t.Helper()
	data, err := os.ReadFile(vectorsPath)
	require.NoError(t, err)
	var file vectorFile
	require.NoError(t, json.Unmarshal(data, &file))
	require.NotEmpty(t, file.Vectors)
	return file.Vectors
}

// Acceptance 8.
func TestVectors(t *testing.T) {
	if *updateVectors {
		writeVectors(t)
	}
	covered := make(map[tls.SignatureScheme]bool)
	for _, v := range readVectors(t) {
		covered[v.SignatureScheme] = true
		t.Run(v.Name, func(t *testing.T) {
			if !schemeSupported(v.SignatureScheme) {
				t.Skipf("this build does not support %v", v.SignatureScheme)
			}
			key, err := x509.ParsePKCS8PrivateKey(v.PrivateKey)
			require.NoError(t, err)
			signer, ok := key.(crypto.Signer)
			require.True(t, ok)
			role := v.role()

			requester, answerer := v.connection(t, role.peer()), v.connection(t, role)
			req, err := requester.newRequest(v.RequestContext, RequestOptions{ServerName: v.RequestName})
			require.NoError(t, err)
			assert.Equal(t, v.Request, hexBytes(req.Bytes()))
			peerReq, err := answerer.ParseRequest(v.Request)
			require.NoError(t, err)
			assert.Equal(t, v.RequestName, peerReq.ServerName())
			assert.Equal(t, v.RequestSchemes, peerReq.Schemes())

			recorder := &recordingSigner{Signer: signer, signature: v.Signature}
			auth, err := peerReq.Authenticate(v.chain(), recorder)
			require.NoError(t, err)
			assert.Equal(t, v.SignedContent, hexBytes(recorder.message))
			assert.Equal(t, v.Authenticator, hexBytes(auth))
			got, err := req.Verify(v.Authenticator, accept)
			require.NoError(t, err)
			assert.Equal(t, v.SignatureScheme, got.Scheme)

			// A new signature with the key of the vector.
			requester, answerer = v.connection(t, role.peer()), v.connection(t, role)
			req, err = requester.newRequest(v.RequestContext, RequestOptions{ServerName: v.RequestName})
			require.NoError(t, err)
			peerReq, err = answerer.ParseRequest(v.Request)
			require.NoError(t, err)
			auth, err = peerReq.Authenticate(v.chain(), signer)
			require.NoError(t, err)
			_, err = req.Verify(auth, accept)
			require.NoError(t, err)

			requester, answerer = v.connection(t, role.peer()), v.connection(t, role)
			req, err = requester.newRequest(v.RequestContext, RequestOptions{ServerName: v.RequestName})
			require.NoError(t, err)
			peerReq, err = answerer.ParseRequest(v.Request)
			require.NoError(t, err)
			empty, err := peerReq.Decline()
			require.NoError(t, err)
			assert.Equal(t, v.EmptyAuthenticator, hexBytes(empty))
			_, err = req.Verify(v.EmptyAuthenticator, accept)
			require.ErrorIs(t, err, ErrPeerDeclined)
		})
	}
	for _, scheme := range append(slices.Clone(mldsaSchemes), classicalSchemes...) {
		assert.True(t, covered[scheme], "no vector for %v", scheme)
	}
}

// TestVectors_ByHand computes the expected bytes from RFC 9261 again, without the
// code of the package, so that a mistake there does not hide in the vectors that
// it wrote.
func TestVectors_ByHand(t *testing.T) {
	u16 := func(n int) []byte { return []byte{byte(n >> 8), byte(n)} }
	u24 := func(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }
	message := func(messageType byte, body []byte) []byte {
		return slices.Concat([]byte{messageType}, u24(len(body)), body)
	}
	for _, v := range readVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			hash := crypto.SHA256
			if v.CipherSuite == 0x1302 {
				hash = crypto.SHA384
			}
			sum := func(parts ...[]byte) []byte {
				h := hash.New()
				h.Write(slices.Concat(parts...))
				return h.Sum(nil)
			}
			requestType, handshakeContext, finishedKey := byte(17), v.ServerHandshakeContext, v.ServerFinishedKey
			if v.AuthenticatorRole == "client" {
				requestType, handshakeContext, finishedKey = 13, v.ClientHandshakeContext, v.ClientFinishedKey
			}
			finished := func(parts ...[]byte) []byte {
				mac := hmac.New(hash.New, finishedKey)
				mac.Write(sum(append([][]byte{handshakeContext}, parts...)...))
				return message(20, mac.Sum(nil))
			}

			n := 2 * len(v.RequestSchemes)
			extensions := slices.Concat(u16(13), u16(n+2), u16(n))
			for _, scheme := range v.RequestSchemes {
				extensions = append(extensions, u16(int(scheme))...)
			}
			if name := v.RequestName; name != "" {
				extensions = slices.Concat(extensions, u16(0), u16(len(name)+5), u16(len(name)+3), []byte{0}, u16(len(name)), []byte(name))
			}
			context := slices.Concat([]byte{byte(len(v.RequestContext))}, v.RequestContext)
			request := message(requestType, slices.Concat(context, u16(len(extensions)), extensions))
			assert.Equal(t, v.Request, hexBytes(request))

			var entries []byte
			for _, certificate := range v.CertificateChain {
				entries = slices.Concat(entries, u24(len(certificate)), certificate, u16(0))
			}
			certificate := message(11, slices.Concat(context, u24(len(entries)), entries))
			content := slices.Concat(slices.Repeat([]byte{' '}, 64), []byte("Exported Authenticator\x00"),
				sum(handshakeContext, request, certificate))
			assert.Equal(t, v.SignedContent, hexBytes(content))
			verify := message(15, slices.Concat(u16(int(v.SignatureScheme)), u16(len(v.Signature)), v.Signature))
			assert.Equal(t, v.Authenticator, hexBytes(slices.Concat(certificate, verify, finished(request, certificate, verify))))
			assert.Equal(t, v.EmptyAuthenticator, hexBytes(finished(request, message(11, slices.Concat(context, u24(0))))))
		})
	}
}

// writeVectors makes new vectors for every scheme. The exporter values are random
// bytes: a vector starts at the exporter, not at a TLS handshake.
func writeVectors(t *testing.T) {
	t.Helper()
	random := func(n int) []byte {
		out := make([]byte, n)
		rand.Read(out) // never returns an error: it ends the program instead
		return out
	}
	file := vectorFile{Description: "RFC 9261 exported authenticators over TLS 1.3. Byte strings are hexadecimal; " +
		"cipher suites and signature schemes are the decimal values of the IANA TLS registries. " +
		"The keys are for tests only."}
	suites := []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
	for i, scheme := range SupportedSchemes() {
		roles := []Role{RoleClient, RoleServer}
		if scheme != p256 && scheme != tls.MLDSA65 {
			roles = roles[i%2 : i%2+1] // one role, to keep the file small
		}
		id := newIdentity(t, scheme)
		key, err := x509.MarshalPKCS8PrivateKey(id.signer)
		require.NoError(t, err)
		for _, role := range roles {
			suite := suites[len(file.Vectors)%len(suites)]
			hash, err := authenticatorHash(suite)
			require.NoError(t, err)
			v := vector{
				Name:                   fmt.Sprintf("%v %v %s", role, scheme, tls.CipherSuiteName(suite)),
				AuthenticatorRole:      role.String(),
				CipherSuite:            suite,
				ClientHandshakeContext: random(hash.Size()),
				ClientFinishedKey:      random(hash.Size()),
				ServerHandshakeContext: random(hash.Size()),
				ServerFinishedKey:      random(hash.Size()),
				RequestContext:         random(contextSize),
				RequestSchemes:         []tls.SignatureScheme{scheme},
				CertificateChain:       []hexBytes{id.chain[0]},
				PrivateKey:             key,
				SignatureScheme:        scheme,
			}
			if scheme != p256 {
				v.RequestSchemes = append(v.RequestSchemes, p256)
			}
			if role == RoleServer {
				v.RequestName = testServerName
			}
			req, err := v.connection(t, role.peer()).newRequest(v.RequestContext, RequestOptions{ServerName: v.RequestName})
			require.NoError(t, err)
			v.Request = req.Bytes()
			recorder := &recordingSigner{Signer: id.signer}
			peerReq, err := v.connection(t, role).ParseRequest(v.Request)
			require.NoError(t, err)
			v.Authenticator, err = peerReq.Authenticate(id.chain, recorder)
			require.NoError(t, err)
			v.SignedContent, v.Signature = recorder.message, recorder.signature
			peerReq, err = v.connection(t, role).ParseRequest(v.Request)
			require.NoError(t, err)
			v.EmptyAuthenticator, err = peerReq.Decline()
			require.NoError(t, err)
			file.Vectors = append(file.Vectors, v)
		}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vectorsPath, append(data, '\n'), 0o644))
}
