// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Fixed values the generated fixtures and the tests agree on.
const (
	fixtureHostname  = "example.com"
	fixtureDNSPort   = "1053"
	fixtureHTTPSPort = "8443"
	fixtureValidity  = 10 * 365 * 24 * time.Hour
)

// generateFixtures writes the suite's PKI, CoreDNS zone and
// metadata into dir. It replaced testdata/gen.sh in #75, when this repository
// stopped carrying shell scripts, and produces the same set of files:
//
//	ca.pem, ca.key          self-signed root CA (RSA 4096)
//	server.pem, server.key  server certificate signed by the CA (RSA 2048),
//	                        SAN example.com, localhost, 127.0.0.1
//	client.pem, client.key  self-signed client certificate (ECDSA P-256) for the
//	                        two-sided pinned form
//	db.example.com          zone with the DANE-EE / DANE-TA TLSA records
//	Corefile                CoreDNS configuration serving that zone
//	metadata.env            the values the tests assert against
//
// Test key material is generated on every run and never committed
// (security-review.md section 3). The SPKI pin and the TLSA hashes are
// computed here in Go rather than read back from the CLI, so the tests that
// compare the CLI's output against metadata.env check it against an
// independent computation. openssl is no longer needed.
func generateFixtures(dir string) error {
	now := time.Now()

	caKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return fmt.Errorf("generating CA key: %w", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "TrustStrap Test Root CA", Organization: []string{"TrustStrap Integration Tests"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(fixtureValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("signing CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parsing CA certificate: %w", err)
	}

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generating server key: %w", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: fixtureHostname},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(fixtureValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{fixtureHostname, "localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("signing server certificate: %w", err)
	}
	serverCert, err := x509.ParseCertificate(serverDER)
	if err != nil {
		return fmt.Errorf("parsing server certificate: %w", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating client key: %w", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "TrustStrap Test Client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(fixtureValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, clientTemplate, &clientKey.PublicKey, clientKey)
	if err != nil {
		return fmt.Errorf("signing client certificate: %w", err)
	}
	clientCert, err := x509.ParseCertificate(clientDER)
	if err != nil {
		return fmt.Errorf("parsing client certificate: %w", err)
	}

	for name, block := range map[string]*pem.Block{
		"client.pem": {Type: "CERTIFICATE", Bytes: clientDER},
		"ca.pem":     {Type: "CERTIFICATE", Bytes: caDER},
		"server.pem": {Type: "CERTIFICATE", Bytes: serverDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	for name, key := range map[string]crypto.Signer{"ca.key": caKey, "server.key": serverKey, "client.key": clientKey} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return fmt.Errorf("encoding %s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}

	// DANE-EE (usage 3) pins the server's SPKI, DANE-TA (usage 2) the CA's;
	// selector 1 (SPKI), matching type 1 (SHA-256) for both. The SPKI pin is
	// the same digest of the server's key.
	eeHash := spkiSHA256(serverCert)
	taHash := spkiSHA256(caCert)

	zone := fmt.Sprintf(`$ORIGIN %[1]s.
$TTL 300

@   IN  SOA ns1.%[1]s. admin.%[1]s. (
        2024010101  ; serial
        3600        ; refresh
        900         ; retry
        604800      ; expire
        300         ; minimum TTL
    )

    IN  NS  ns1.%[1]s.

ns1 IN  A   127.0.0.1
@   IN  A   127.0.0.1

; DANE-EE (usage=3) SPKI SHA-256 - server cert on port 8443
_8443._tcp  IN  TLSA  3 1 1 %[2]s

; DANE-TA (usage=2) SPKI SHA-256 - CA cert on port 8444
_8444._tcp  IN  TLSA  2 1 1 %[3]s

; Both records on port 8445 (for dane show multi-record test)
_8445._tcp  IN  TLSA  3 1 1 %[2]s
_8445._tcp  IN  TLSA  2 1 1 %[3]s
`, fixtureHostname, eeHash, taHash)

	corefile := fmt.Sprintf("%s:%s {\n    file db.%s\n    log\n    errors\n}\n", fixtureHostname, fixtureDNSPort, fixtureHostname)

	metadata := strings.Join([]string{
		"SPKI_PIN=" + eeHash,
		"CLIENT_PIN=" + spkiSHA256(clientCert),
		"DANE_EE_HASH=" + eeHash,
		"DANE_TA_HASH=" + taHash,
		"DNS_PORT=" + fixtureDNSPort,
		"HTTPS_PORT=" + fixtureHTTPSPort,
		"HOSTNAME=" + fixtureHostname,
	}, "\n") + "\n"

	for name, content := range map[string]string{
		"db." + fixtureHostname: zone,
		"Corefile":              corefile,
		"metadata.env":          metadata,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	return nil
}

// spkiSHA256 is the lowercase hex SHA-256 of a certificate's
// SubjectPublicKeyInfo -- the TLSA 1 1 digest and the SPKI pin.
func spkiSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// serial is a random positive 128-bit certificate serial number.
func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return n.Add(n, big.NewInt(1))
}
