// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/exportedauth"
)

// A TLS client asks the server to prove that it also holds the certificate of
// another name. Both ends are in one process here, so the messages are passed as
// variables. An application sends them to the peer, for example on the TLS
// connection.
func Example() {
	ca, err := newAuthority()
	if err != nil {
		fmt.Println(err)
		return
	}
	clientTLS, serverTLS, closeTLS, err := connect(ca, "server.example")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer closeTLS()
	schemes := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}

	// Each side makes one Connection and keeps it as long as the TLS connection.
	clientState := clientTLS.ConnectionState()
	client, err := exportedauth.NewConnection(&clientState, exportedauth.Config{
		Role: exportedauth.RoleClient, Schemes: schemes,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	serverState := serverTLS.ConnectionState()
	server, err := exportedauth.NewConnection(&serverState, exportedauth.Config{
		Role: exportedauth.RoleServer, Schemes: schemes,
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	// The client asks for the certificate of other.example.
	req, err := client.NewRequest(exportedauth.RequestOptions{ServerName: "other.example"})
	if err != nil {
		fmt.Println(err)
		return
	}

	// The server reads the request and answers with that certificate and its key.
	peerReq, err := server.ParseRequest(req.Bytes())
	if err != nil {
		fmt.Println(err)
		return
	}
	chain, key, err := ca.issue(peerReq.ServerName(), x509.ExtKeyUsageServerAuth)
	if err != nil {
		fmt.Println(err)
		return
	}
	answer, err := peerReq.Authenticate(chain, key)
	if err != nil {
		fmt.Println(err)
		return
	}

	// The client checks the answer. The callback decides whether the certificate
	// is trusted and has the right name: the package does not check that.
	identity, err := req.Verify(answer, func(chain []*x509.Certificate) error {
		intermediates := x509.NewCertPool()
		for _, certificate := range chain[1:] {
			intermediates.AddCert(certificate)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{
			Roots: ca.roots, Intermediates: intermediates, DNSName: "other.example",
		})
		return err
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("The TLS certificate is for", clientState.PeerCertificates[0].DNSNames[0])
	fmt.Println("The server also proved", identity.Chain[0].DNSNames[0])
	fmt.Println("Signature scheme:", identity.Scheme)

	// Output:
	// The TLS certificate is for server.example
	// The server also proved other.example
	// Signature scheme: ECDSAWithP256AndSHA256
}

// A server asks the client for a certificate after the handshake. The request of
// a server has no server name, and the callback must ask for a certificate for
// client authentication.
func ExampleRequest_Verify() {
	ca, err := newAuthority()
	if err != nil {
		fmt.Println(err)
		return
	}
	client, server, closeTLS, err := connectionPair(ca)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer closeTLS()

	req, err := server.NewRequest(exportedauth.RequestOptions{})
	if err != nil {
		fmt.Println(err)
		return
	}

	// The client answers.
	chain, key, err := ca.issue("device.example", x509.ExtKeyUsageClientAuth)
	if err != nil {
		fmt.Println(err)
		return
	}
	peerReq, err := client.ParseRequest(req.Bytes())
	if err != nil {
		fmt.Println(err)
		return
	}
	answer, err := peerReq.Authenticate(chain, key)
	if err != nil {
		fmt.Println(err)
		return
	}

	validate := func(chain []*x509.Certificate) error {
		intermediates := x509.NewCertPool()
		for _, certificate := range chain[1:] {
			intermediates.AddCert(certificate)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{
			Roots: ca.roots, Intermediates: intermediates, DNSName: "device.example",
			// Without KeyUsages, only a server certificate is accepted.
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		return err
	}
	identity, err := req.Verify(answer, validate)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("The client proved", identity.Chain[0].DNSNames[0])

	// A request takes one answer.
	_, err = req.Verify(answer, validate)
	fmt.Println("Answered before:", errors.Is(err, exportedauth.ErrAlreadyAnswered))

	// Output:
	// The client proved device.example
	// Answered before: true
}

// The server has no certificate for the name in the request, and refuses. The
// refusal is authenticated: only the peer of this TLS connection can make it.
func ExamplePeerRequest_Decline() {
	ca, err := newAuthority()
	if err != nil {
		fmt.Println(err)
		return
	}
	client, server, closeTLS, err := connectionPair(ca)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer closeTLS()

	req, err := client.NewRequest(exportedauth.RequestOptions{ServerName: "unknown.example"})
	if err != nil {
		fmt.Println(err)
		return
	}

	peerReq, err := server.ParseRequest(req.Bytes())
	if err != nil {
		fmt.Println(err)
		return
	}
	answer, err := peerReq.Decline()
	if err != nil {
		fmt.Println(err)
		return
	}

	// The client does not know yet that the answer is a refusal, so it passes the
	// same callback as for any other answer.
	identity, err := req.Verify(answer, func(chain []*x509.Certificate) error {
		intermediates := x509.NewCertPool()
		for _, certificate := range chain[1:] {
			intermediates.AddCert(certificate)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{
			Roots: ca.roots, Intermediates: intermediates, DNSName: "unknown.example",
		})
		return err
	})
	switch {
	case errors.Is(err, exportedauth.ErrPeerDeclined):
		fmt.Println("The server has no certificate for", peerReq.ServerName())
	case err != nil:
		fmt.Println(err)
	default:
		fmt.Println("The server proved", identity.Chain[0].DNSNames[0])
	}

	// Output:
	// The server has no certificate for unknown.example
}

// authority is a certificate authority for the examples.
type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	roots       *x509.CertPool
}

func newAuthority() (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return &authority{certificate: certificate, key: key, roots: roots}, nil
}

// issue makes a key and a certificate for a DNS name. The chain is in DER, without
// the root.
func (a *authority) issue(name string, usage x509.ExtKeyUsage) (chain [][]byte, key *ecdsa.PrivateKey, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, key.Public(), a.key)
	if err != nil {
		return nil, nil, err
	}
	return [][]byte{der}, key, nil
}

// connect makes a TLS 1.3 connection in memory to a server with the given name,
// and completes the handshake. The caller calls closeTLS at the end.
func connect(ca *authority, serverName string) (client, server *tls.Conn, closeTLS func(), err error) {
	chain, key, err := ca.issue(serverName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, nil, nil, err
	}
	clientPipe, serverPipe := net.Pipe()
	closeTLS = func() {
		if err := errors.Join(clientPipe.Close(), serverPipe.Close()); err != nil {
			fmt.Println(err)
		}
	}
	client = tls.Client(clientPipe, &tls.Config{
		RootCAs: ca.roots, ServerName: serverName, MinVersion: tls.VersionTLS13,
	})
	server = tls.Server(serverPipe, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		// net.Pipe has no buffer, so the server would wait until the client reads
		// the session ticket.
		SessionTicketsDisabled: true,
	})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := errors.Join(client.Handshake(), <-done); err != nil {
		closeTLS()
		return nil, nil, nil, err
	}
	return client, server, closeTLS, nil
}

// connectionPair makes a TLS connection and returns the Connection of each end.
func connectionPair(ca *authority) (client, server *exportedauth.Connection, closeTLS func(), err error) {
	clientTLS, serverTLS, closeTLS, err := connect(ca, "server.example")
	if err != nil {
		return nil, nil, nil, err
	}
	schemes := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}
	clientState, serverState := clientTLS.ConnectionState(), serverTLS.ConnectionState()
	client, clientErr := exportedauth.NewConnection(&clientState, exportedauth.Config{
		Role: exportedauth.RoleClient, Schemes: schemes,
	})
	server, serverErr := exportedauth.NewConnection(&serverState, exportedauth.Config{
		Role: exportedauth.RoleServer, Schemes: schemes,
	})
	if err := errors.Join(clientErr, serverErr); err != nil {
		closeTLS()
		return nil, nil, nil, err
	}
	return client, server, closeTLS, nil
}
