// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"bytes"
	"crypto/tls"
	"slices"
	"testing"
)

// fuzzConnection returns a Connection with fixed exporter values.
func fuzzConnection(f *testing.F, role Role) *Connection {
	f.Helper()
	conn, err := NewConnectionFromExporter(ExporterParams{
		Version:     tls.VersionTLS13,
		CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		Export: func(label string, _ []byte, length int) ([]byte, error) {
			return bytes.Repeat([]byte(label), length)[:length], nil
		},
	}, Config{Role: role, Schemes: []tls.SignatureScheme{p256}})
	if err != nil {
		f.Fatal(err)
	}
	return conn
}

// FuzzParseAuthenticator checks that the parser accepts one encoding only, and
// that no input from a peer without the keys is an answer.
func FuzzParseAuthenticator(f *testing.F) {
	id := newIdentity(f, p256)
	client, server := fuzzConnection(f, RoleClient), fuzzConnection(f, RoleServer)
	other, peerReq := request(f, client, server)
	auth, err := peerReq.Authenticate(id.chain, id.signer)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(auth)
	server.releaseContext(other.context)
	empty, err := peerReq.Decline()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(empty)
	f.Add([]byte{})
	open, err := client.NewRequest(RequestOptions{})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if got, err := open.Verify(data, accept); err == nil || got != nil {
			t.Fatal("authenticator accepted")
		}
		m, err := parseAuthenticator(data)
		if err != nil {
			return
		}
		again, err := marshalFinished(m.finished)
		if err != nil {
			t.Fatal(err)
		}
		if !m.empty() {
			certificate, err := marshalCertificate(m.context, m.chain)
			if err != nil {
				t.Fatal(err)
			}
			verify, err := marshalCertificateVerify(m.scheme, m.signature)
			if err != nil {
				t.Fatal(err)
			}
			again = slices.Concat(certificate, verify, again)
		}
		if !bytes.Equal(again, data) {
			t.Fatal("authenticator has a second encoding")
		}
	})
}

// FuzzParseRequest checks that a request that is accepted has what the answer
// needs, and can be answered.
func FuzzParseRequest(f *testing.F) {
	for _, role := range []Role{RoleClient, RoleServer} {
		req, err := fuzzConnection(f, role).NewRequest(RequestOptions{})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(req.Bytes())
	}
	named, err := fuzzConnection(f, RoleClient).NewRequest(RequestOptions{ServerName: testServerName})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(named.Bytes())
	conns := []*Connection{fuzzConnection(f, RoleClient), fuzzConnection(f, RoleServer)}

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, conn := range conns {
			peerReq, err := conn.ParseRequest(data)
			if err != nil {
				continue
			}
			if len(peerReq.Schemes()) == 0 || len(peerReq.Context()) > 255 {
				t.Fatal("incomplete request accepted")
			}
			if _, err := peerReq.Decline(); err != nil {
				t.Fatal(err)
			}
			conn.releaseContext(peerReq.Context())
		}
	})
}
