// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// CLI: spki fetch (negative test: the pin of another key must fail)
// ---------------------------------------------------------------------------

func TestSPKIFetchWrongPin(t *testing.T) {
	serverURL := startHTTPSServer(t,
		filepath.Join(testdataDir, "server.pem"),
		filepath.Join(testdataDir, "server.key"),
		filepath.Join(testdataDir, "ca.pem"),
	)
	fetchArgs := func(pin string) []string {
		return []string{"spki", "fetch", "--server-url", serverURL, "--pin", pin}
	}

	// The command works with the pin of the server's key, so only the pin can
	// make the second fetch fail.
	stdout := runCLIMustSucceed(t, fetchArgs(metaSPKIPin)...)
	assertBundleMatchesCA(t, stdout, "spki fetch with the right pin")

	// The DANE-TA hash is the SHA-256 of the CA's SPKI, so it is a valid pin of
	// a key that this server does not present.
	stdout, stderr, err := runCLI(t, fetchArgs(metaDANETAHash)...)
	assertFetchRejected(t, stdout, stderr, err, "SPKI pin mismatch")
}

// ---------------------------------------------------------------------------
// CLI: dane fetch (negative test: a certificate that the TLSA record does not
// match must fail)
// ---------------------------------------------------------------------------

func TestDANEFetchWrongServerCert(t *testing.T) {
	caFile := filepath.Join(testdataDir, "ca.pem")
	fetchArgs := func(serverURL string) []string {
		// Port 8443 has DANE-EE (3 1 1) for server.pem.
		return []string{"dane", "fetch",
			"--hostname", metaHostname,
			"--port", "8443",
			"--dns-server", "127.0.0.1:" + metaDNSPort,
			"--server-url", serverURL,
		}
	}

	// The command works against the server with the right certificate, so the
	// lookup and the flags are correct.
	rightURL := startHTTPSServer(t,
		filepath.Join(testdataDir, "server.pem"),
		filepath.Join(testdataDir, "server.key"),
		caFile,
	)
	stdout := runCLIMustSucceed(t, fetchArgs(rightURL)...)
	assertBundleMatchesCA(t, stdout, "dane fetch from the right server")

	// The other server serves the same bundle and has a certificate for the same
	// name, but with another key.
	certFile, keyFile := writeOtherServerCert(t)
	wrongURL := startHTTPSServer(t, certFile, keyFile, caFile)
	stdout, stderr, err := runCLI(t, fetchArgs(wrongURL)...)
	assertFetchRejected(t, stdout, stderr, err, "TLSA verification failed")
}

// ---------------------------------------------------------------------------
// CLI: dane fetch (DANE-TA: the record matches the CA in the server's chain)
// ---------------------------------------------------------------------------

func TestDANEFetchTrustAnchor(t *testing.T) {
	caFile := filepath.Join(testdataDir, "ca.pem")

	// A DANE-TA record needs the CA certificate in the chain that the server
	// presents, so the certificate file has the server certificate and the CA.
	serverPEM, err := os.ReadFile(filepath.Join(testdataDir, "server.pem"))
	if err != nil {
		t.Fatalf("reading server certificate: %v", err)
	}
	chainFile := filepath.Join(t.TempDir(), "chain.pem")
	if err := os.WriteFile(chainFile, append(serverPEM, expectedCABundle...), 0o600); err != nil {
		t.Fatalf("writing certificate chain: %v", err)
	}
	serverURL := startHTTPSServer(t, chainFile, filepath.Join(testdataDir, "server.key"), caFile)

	// Port 8444 has only the DANE-TA (2 1 1) record for the CA.
	stdout := runCLIMustSucceed(t, "dane", "fetch",
		"--hostname", metaHostname,
		"--port", "8444",
		"--dns-server", "127.0.0.1:"+metaDNSPort,
		"--server-url", serverURL,
	)
	assertBundleMatchesCA(t, stdout, "dane fetch with a DANE-TA record")
}

// assertFetchRejected fails the test unless the CLI returned an error, gave
// reason in its error output and wrote nothing to stdout.
func assertFetchRejected(t *testing.T, stdout, stderr string, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Error("the fetch should have failed but succeeded")
	}
	if !strings.Contains(stderr, reason) {
		t.Errorf("expected %q in error output:\n%s", reason, stderr)
	}
	if stdout != "" {
		t.Errorf("a rejected fetch must write nothing to stdout, got:\n%s", stdout)
	}
}

// writeOtherServerCert writes a new self-signed certificate for the host name of
// the fixtures, and its key, to a temporary directory. It returns the paths of
// the two PEM files.
func writeOtherServerCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: metaHostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{metaHostname},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}

	dir := t.TempDir()
	certFile = filepath.Join(dir, "other.pem")
	keyFile = filepath.Join(dir, "other.key")
	for path, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: certDER},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
	return certFile, keyFile
}
