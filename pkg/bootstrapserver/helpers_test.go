// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// The issuing CA of every test server certificate. TestMain makes it the
// system trust store, which the direct method is bound to.
var (
	testCA    *x509.Certificate
	testCAKey *ecdsa.PrivateKey
)

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "bootstrapserver-test-")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	testCAKey = mustKey()
	testCA = mustCertificate(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "test root"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, testCAKey.Public(), testCAKey)

	file := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(file, certificatePEM(testCA), 0o600); err != nil {
		panic(err)
	}
	if err := os.Setenv("SSL_CERT_FILE", file); err != nil {
		panic(err)
	}
	return m.Run()
}

func mustKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

// mustCertificate signs template; a nil parent makes it self-signed.
func mustCertificate(template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		panic(err)
	}
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(time.Hour)
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert
}

func certificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemCertificateType, Bytes: cert.Raw})
}

// peer is one side of a session: a leaf under testCA, and its pin.
type peer struct {
	cert tls.Certificate
	pin  string
}

func newPeer(t *testing.T) peer {
	t.Helper()
	key := mustKey()
	leaf := mustCertificate(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "peer"},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature,
	}, testCA, key.Public(), testCAKey)
	return peer{
		cert: tls.Certificate{Certificate: [][]byte{leaf.Raw, testCA.Raw}, PrivateKey: key},
		pin:  spkipin.ComputeSPKIPin(leaf),
	}
}

// staticProvider gives the same bundle, or error, every time.
type staticProvider struct {
	bundle []byte
	err    error
}

func (p staticProvider) CABundle() ([]byte, error) { return p.bundle, p.err }

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testConfig is a working one-sided configuration on a free loopback port.
func testConfig(p peer) *Config {
	return &Config{
		ListenAddr:     "127.0.0.1:0",
		Certificate:    p.cert,
		BundleProvider: staticProvider{bundle: certificatePEM(testCA)},
		Logger:         discardLogger(),
	}
}

// startServer starts a server and stops it with the test.
func startServer(t *testing.T, cfg *Config) *Server {
	t.Helper()
	srv, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, srv.Stop(ctx))
	})
	return srv
}

func serverURL(srv *Server) string { return "https://" + srv.Addr().String() }
