// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build integration

// Package integration runs the truststrap CLI end to end: against a CoreDNS
// server, against HTTPS servers inside the test process, and against
// `truststrap serve`. The zone is not signed, so the suite does not cover DNSSEC.
//
// The files have the integration build tag, so a plain `go test ./...` leaves
// them out. `make integration-test` runs the suite in a container and needs only
// Docker. `make integration-test-host` runs it on the host and needs coredns on
// PATH and TCP and UDP port 1053 free.
package integration

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Package state that TestMain sets before the tests run.
var (
	projectRoot string
	cliBinary   string
	testdataDir string

	// The generated ca.pem, which every fetch must return.
	expectedCABundle []byte

	// Values that loadMetadata reads from metadata.env.
	metaNoisePublicKey string
	metaSPKIPin        string
	metaDANEEEHash     string
	metaDANETAHash     string
	metaDNSPort        string
	metaHTTPSPort      string
	metaHostname       string

	// CoreDNS process that TestMain starts and stops.
	corednsCmd *exec.Cmd
)

// TestMain prepares what the tests share, runs them and cleans up:
//  1. Find the project root, and build the CLI if bin/truststrap does not exist
//  2. Generate new fixtures in a temporary directory
//  3. Load the metadata and the CA bundle
//  4. Start CoreDNS and wait until it accepts connections
//  5. Run the tests
//  6. Stop CoreDNS and remove the temporary directory
//
// It exits with an error, before any test runs, if one of the steps 1 to 4 fails.
func TestMain(m *testing.M) {
	var err error

	projectRoot, err = findProjectRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	cliBinary = filepath.Join(projectRoot, "bin", "truststrap")

	// Build the CLI only if it is missing. An existing binary is used as it is,
	// even if it is older than the source; the make targets build it first.
	if _, err := os.Stat(cliBinary); os.IsNotExist(err) {
		fmt.Println("==> Building CLI binary...")
		cmd := exec.Command("make", "build-cli")
		cmd.Dir = projectRoot
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: make build-cli failed: %v\n", err)
			os.Exit(1)
		}
	}

	// Generate a new PKI, Noise key and DNS zone for this run, in a new
	// temporary directory.
	testdataDir, err = os.MkdirTemp("", "truststrap-integration-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: creating the fixture directory: %v\n", err)
		os.Exit(1)
	}
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
		os.RemoveAll(testdataDir) //nolint:errcheck
		os.Exit(1)
	}
	fmt.Println("==> Generating fixtures in", testdataDir)
	if err := generateFixtures(testdataDir, cliBinary); err != nil {
		fail("generating fixtures: %v", err)
	}
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Load metadata.
	if err := loadMetadata(filepath.Join(testdataDir, "metadata.env")); err != nil {
		fail("loading metadata: %v", err)
	}

	// Load the expected CA bundle once.
	expectedCABundle, err = os.ReadFile(caFile)
	if err != nil {
		fail("reading CA bundle: %v", err)
	}

	// The DANE tests look up TLSA records from CoreDNS. Check for the binary
	// here, so that the message says what is missing and how to run the suite
	// without installing it.
	if _, err := exec.LookPath("coredns"); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: coredns is not on PATH.")
		fmt.Fprintln(os.Stderr, "  The integration suite drives a real CoreDNS instance.")
		fmt.Fprintln(os.Stderr, "  Run `make integration-test`, which builds and runs the")
		fmt.Fprintln(os.Stderr, "  containerised suite (test/integration/Dockerfile) with it baked in.")
		os.RemoveAll(testdataDir) //nolint:errcheck
		os.Exit(1)
	}

	// Start CoreDNS.
	fmt.Println("==> Starting CoreDNS on port", metaDNSPort)
	corednsCmd = exec.Command("coredns", "-conf", filepath.Join(testdataDir, "Corefile"))
	corednsCmd.Dir = testdataDir
	corednsCmd.Stdout = os.Stdout
	corednsCmd.Stderr = os.Stderr
	if err := corednsCmd.Start(); err != nil {
		fail("starting CoreDNS: %v", err)
	}

	// Wait for CoreDNS to be ready.
	dnsAddr := "127.0.0.1:" + metaDNSPort
	if err := waitForPort(dnsAddr, 10*time.Second); err != nil {
		corednsCmd.Process.Kill() //nolint:errcheck
		fail("CoreDNS not ready: %v", err)
	}
	fmt.Println("==> CoreDNS ready on", dnsAddr)

	// Run tests.
	code := m.Run()

	// Tear down CoreDNS.
	fmt.Println("==> Stopping CoreDNS...")
	corednsCmd.Process.Kill() //nolint:errcheck
	corednsCmd.Wait()         //nolint:errcheck
	os.RemoveAll(testdataDir) //nolint:errcheck

	os.Exit(code)
}

// ---------------------------------------------------------------------------
// CLI: version
// ---------------------------------------------------------------------------

func TestVersion(t *testing.T) {
	// The Makefile builds the version in the VERSION file into the CLI.
	versionData, err := os.ReadFile(filepath.Join(projectRoot, "VERSION"))
	if err != nil {
		t.Fatalf("reading VERSION file: %v", err)
	}
	expectedVersion := strings.TrimSpace(string(versionData))

	stdout := runCLIMustSucceed(t, "version")
	expected := fmt.Sprintf("truststrap version %s\n", expectedVersion)
	if stdout != expected {
		t.Fatalf("version mismatch:\n  got:  %q\n  want: %q", stdout, expected)
	}
}

// ---------------------------------------------------------------------------
// CLI: noise generate, noise show
// ---------------------------------------------------------------------------

func TestNoiseGenerateAndShow(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "test-noise.key")

	// Generate a new keypair.
	genOut := runCLIMustSucceed(t, "noise", "generate", "--output", keyFile)
	pubKey := extractValue(t, genOut, "Public key: ")
	if len(pubKey) != 64 {
		t.Fatalf("expected 64 hex char public key, got %d chars: %q", len(pubKey), pubKey)
	}

	// Validate the public key is valid hex.
	if _, err := hex.DecodeString(pubKey); err != nil {
		t.Fatalf("public key is not valid hex: %v", err)
	}

	// Verify the key file was written to disk.
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("key file not written: %v", err)
	}
	privKeyHex := strings.TrimSpace(string(keyData))
	if len(privKeyHex) != 64 {
		t.Fatalf("expected 64 hex char private key on disk, got %d: %q", len(privKeyHex), privKeyHex)
	}
	if _, err := hex.DecodeString(privKeyHex); err != nil {
		t.Fatalf("private key on disk is not valid hex: %v", err)
	}

	// Verify key file permissions are restricted.
	info, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Fatalf("key file permissions: got %o, want 0600", perm)
	}

	// Show the public key from the generated file.
	showOut := runCLIMustSucceed(t, "noise", "show", "--key-file", keyFile)
	showPubKey := extractValue(t, showOut, "Public key: ")
	if pubKey != showPubKey {
		t.Fatalf("generate and show public keys differ:\n  generate: %s\n  show:     %s", pubKey, showPubKey)
	}
}

// ---------------------------------------------------------------------------
// CLI: serve + noise fetch (Noise_NK encrypted channel)
// ---------------------------------------------------------------------------

func TestNoiseServeAndFetch(t *testing.T) {
	caFile := filepath.Join(testdataDir, "ca.pem")
	noiseKeyFile := filepath.Join(testdataDir, "noise-static.key")

	serverPubKey, listenAddr := startNoiseServer(t, caFile, noiseKeyFile)

	// The server must log the public key that `noise show` printed for the same
	// key file when the fixtures were made.
	if serverPubKey != metaNoisePublicKey {
		t.Fatalf("server public key does not match metadata:\n  got:  %s\n  want: %s",
			serverPubKey, metaNoisePublicKey)
	}

	// Fetch the CA bundle over the Noise_NK encrypted channel.
	fetchOut := runCLIMustSucceed(t, "--debug", "noise", "fetch",
		"--server-addr", listenAddr,
		"--server-key", serverPubKey,
	)

	// The fetched PEM must be the CA bundle.
	assertBundleMatchesCA(t, fetchOut, "noise fetch")

	// Parse and validate the PEM is a real X.509 certificate.
	cert := parsePEMCertificate(t, []byte(fetchOut))
	if cert.Subject.CommonName != "TrustStrap Test Root CA" {
		t.Fatalf("unexpected certificate CN: %s", cert.Subject.CommonName)
	}
	if !cert.IsCA {
		t.Fatal("fetched certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// CLI: dane show (real DNS resolution from CoreDNS)
// ---------------------------------------------------------------------------

func TestDANEShow(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort

	// Port 8445 has both DANE-EE and DANE-TA records.
	stdout := runCLIMustSucceed(t, "--debug", "dane", "show",
		"--hostname", metaHostname,
		"--port", "8445",
		"--dns-server", dnsServer,
	)

	// Verify output contains both record types with correct usage values.
	if !strings.Contains(stdout, "DANE-EE") {
		t.Error("dane show output missing DANE-EE record")
	}
	if !strings.Contains(stdout, "DANE-TA") {
		t.Error("dane show output missing DANE-TA record")
	}
	if !strings.Contains(stdout, "Total: 2 record(s)") {
		t.Errorf("expected exactly 2 records in dane show output:\n%s", stdout)
	}

	// Verify the output contains both hashes that the fixtures computed.
	if !strings.Contains(stdout, metaDANEEEHash) {
		t.Errorf("dane show output missing DANE-EE hash %s:\n%s", metaDANEEEHash, stdout)
	}
	if !strings.Contains(stdout, metaDANETAHash) {
		t.Errorf("dane show output missing DANE-TA hash %s:\n%s", metaDANETAHash, stdout)
	}

	// Verify SPKI selector (1) and SHA-256 matching type (1) are shown.
	if !strings.Contains(stdout, "SubjectPublicKeyInfo") {
		t.Error("dane show output missing SubjectPublicKeyInfo selector")
	}
	if !strings.Contains(stdout, "SHA-256") {
		t.Error("dane show output missing SHA-256 matching type")
	}
}

// ---------------------------------------------------------------------------
// CLI: dane generate (single record, default DANE-TA 2 1 1)
// ---------------------------------------------------------------------------

func TestDANEGenerate(t *testing.T) {
	serverCert := filepath.Join(testdataDir, "server.pem")

	// Default: DANE-TA (2) SPKI (1) SHA-256 (1).
	stdout := runCLIMustSucceed(t, "dane", "generate",
		"--cert-file", serverCert,
		"--hostname", metaHostname,
		"--port", "8443",
	)

	// Verify TLSA record format.
	if !strings.Contains(stdout, "_8443._tcp.example.com.") {
		t.Fatalf("expected _8443._tcp.example.com. in output:\n%s", stdout)
	}
	if !strings.Contains(stdout, "IN TLSA 2 1 1") {
		t.Fatalf("expected TLSA 2 1 1 record in output:\n%s", stdout)
	}

	// The record has usage 2 (DANE-TA), but it is made from the server
	// certificate, so its data is the server's SPKI hash. The fixtures keep that
	// hash as the DANE-EE hash; their DANE-TA hash is the one of the CA.
	if !strings.Contains(stdout, metaDANEEEHash) {
		t.Fatalf("DANE generate hash does not match expected server SPKI hash %s:\n%s",
			metaDANEEEHash, stdout)
	}
}

// ---------------------------------------------------------------------------
// CLI: dane generate --all (all common DANE-TA combinations)
// ---------------------------------------------------------------------------

func TestDANEGenerateAll(t *testing.T) {
	serverCert := filepath.Join(testdataDir, "server.pem")

	stdout := runCLIMustSucceed(t, "dane", "generate",
		"--cert-file", serverCert,
		"--hostname", metaHostname,
		"--port", "8443",
		"--all",
	)

	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 TLSA records from --all, got %d:\n%s", len(lines), stdout)
	}

	// Verify all 4 common DANE-TA combinations are present.
	expectedCombinations := []string{
		"IN TLSA 2 0 1", // Full cert, SHA-256
		"IN TLSA 2 1 1", // SPKI, SHA-256
		"IN TLSA 2 0 2", // Full cert, SHA-512
		"IN TLSA 2 1 2", // SPKI, SHA-512
	}
	for _, combo := range expectedCombinations {
		if !strings.Contains(stdout, combo) {
			t.Errorf("--all output missing %s:\n%s", combo, stdout)
		}
	}

	// Verify each line starts with the correct DNS name and record type.
	for i, line := range lines {
		if !strings.HasPrefix(line, "_8443._tcp.example.com. IN TLSA") {
			t.Errorf("line %d has wrong format: %s", i+1, line)
		}
	}
}

// ---------------------------------------------------------------------------
// CLI: dane verify (DANE-EE: server cert verified against real DNS)
// ---------------------------------------------------------------------------

func TestDANEVerifyServerCert(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort
	serverCert := filepath.Join(testdataDir, "server.pem")

	// Port 8443 has DANE-EE (3 1 1) for the server cert.
	stdout := runCLIMustSucceed(t, "dane", "verify",
		"--hostname", metaHostname,
		"--port", "8443",
		"--cert-file", serverCert,
		"--dns-server", dnsServer,
	)

	// Verify the output shows PASS with the correct DANE-EE parameters.
	if !strings.Contains(stdout, "PASS: usage=3 selector=1 matching=1") {
		t.Fatalf("expected PASS with usage=3 selector=1 matching=1:\n%s", stdout)
	}
	if !strings.Contains(stdout, "ALL TLSA records verified successfully") {
		t.Fatalf("expected successful verification:\n%s", stdout)
	}

	// Check the subject line itself: the heading of the record list also has the
	// host name.
	wantSubject := "CN=" + metaHostname
	if subject := extractValue(t, stdout, "Subject:"); subject != wantSubject {
		t.Errorf("certificate subject: got %q, want %q", subject, wantSubject)
	}
}

// ---------------------------------------------------------------------------
// CLI: dane verify (DANE-TA: CA cert verified against real DNS)
// ---------------------------------------------------------------------------

func TestDANEVerifyCACert(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort
	caCert := filepath.Join(testdataDir, "ca.pem")

	// Port 8444 has DANE-TA (2 1 1) for the CA cert.
	stdout := runCLIMustSucceed(t, "dane", "verify",
		"--hostname", metaHostname,
		"--port", "8444",
		"--cert-file", caCert,
		"--dns-server", dnsServer,
	)

	// Verify PASS with DANE-TA parameters.
	if !strings.Contains(stdout, "PASS: usage=2 selector=1 matching=1") {
		t.Fatalf("expected PASS with usage=2 selector=1 matching=1:\n%s", stdout)
	}
	if !strings.Contains(stdout, "ALL TLSA records verified successfully") {
		t.Fatalf("expected successful verification:\n%s", stdout)
	}

	// Verify cert subject shows the CA CN.
	if !strings.Contains(stdout, "TrustStrap Test Root CA") {
		t.Errorf("expected TrustStrap Test Root CA in certificate subject:\n%s", stdout)
	}
}

// ---------------------------------------------------------------------------
// CLI: dane verify (negative test: the wrong certificate must fail)
// ---------------------------------------------------------------------------

func TestDANEVerifyMismatch(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort

	// Port 8443 has DANE-EE (server cert hash).
	// Verifying the CA cert against it must fail, because the SPKI hash differs.
	caCert := filepath.Join(testdataDir, "ca.pem")
	stdout, stderr, err := runCLI(t, "dane", "verify",
		"--hostname", metaHostname,
		"--port", "8443",
		"--cert-file", caCert,
		"--dns-server", dnsServer,
	)

	if err == nil {
		t.Fatal("dane verify with wrong cert should have failed but succeeded")
	}

	// The CLI also reports a failed TLSA lookup as "verification failed". The
	// record in the output shows that the lookup worked, and the FAIL line that
	// the certificate was compared with it.
	wantRecord := "[1] Usage=3 Selector=1 MatchingType=1 Data=" + metaDANEEEHash
	if !strings.Contains(stdout, wantRecord) {
		t.Errorf("expected the TLSA record %q in output:\n%s", wantRecord, stdout)
	}
	if !strings.Contains(stdout, "[1] FAIL: dane: TLSA verification failed") {
		t.Errorf("expected a FAIL line for the TLSA record in output:\n%s", stdout)
	}
	if !strings.Contains(stderr, "not all TLSA records matched the certificate") {
		t.Errorf("expected the mismatch in error output:\n%s", stderr)
	}
}

// ---------------------------------------------------------------------------
// CLI: dane fetch (real DNS + real HTTPS with DANE TLSA verification)
// ---------------------------------------------------------------------------

func TestDANEFetch(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort
	certFile := filepath.Join(testdataDir, "server.pem")
	keyFile := filepath.Join(testdataDir, "server.key")
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Start an HTTPS server that has the server certificate and serves the CA
	// bundle.
	serverURL := startHTTPSServer(t, certFile, keyFile, caFile)

	// DANE fetch: resolves TLSA records from CoreDNS, then connects to the
	// HTTPS server and verifies the TLS certificate against the TLSA records.
	// Port 8443 in DNS has DANE-EE (3 1 1) matching the server cert SPKI. The
	// port selects the TLSA record only; --server-url gives the address to
	// connect to, which has another port.
	stdout := runCLIMustSucceed(t, "--debug", "dane", "fetch",
		"--hostname", metaHostname,
		"--port", "8443",
		"--dns-server", dnsServer,
		"--server-url", serverURL,
	)

	// The fetched bundle must be the CA bundle.
	assertBundleMatchesCA(t, stdout, "dane fetch")

	// Parse PEM and verify it's a valid CA certificate.
	cert := parsePEMCertificate(t, []byte(stdout))
	if !cert.IsCA {
		t.Fatal("DANE-fetched certificate is not a CA")
	}
	if cert.Subject.CommonName != "TrustStrap Test Root CA" {
		t.Fatalf("unexpected certificate CN: %s", cert.Subject.CommonName)
	}
}

// ---------------------------------------------------------------------------
// CLI: spki show (compute SPKI pin from real certificate)
// ---------------------------------------------------------------------------

func TestSPKIShow(t *testing.T) {
	serverCert := filepath.Join(testdataDir, "server.pem")

	stdout := runCLIMustSucceed(t, "spki", "show", "--cert-file", serverCert)

	// Verify the pin matches the value the fixtures computed independently.
	pin := extractValue(t, stdout, "SPKI SHA-256: ")
	if pin != metaSPKIPin {
		t.Fatalf("SPKI pin mismatch:\n  got:  %s\n  want: %s", pin, metaSPKIPin)
	}

	// Verify pin is valid hex (64 chars = 32 bytes SHA-256).
	pinBytes, err := hex.DecodeString(pin)
	if err != nil {
		t.Fatalf("SPKI pin is not valid hex: %v", err)
	}
	if len(pinBytes) != 32 {
		t.Fatalf("SPKI pin is %d bytes, expected 32", len(pinBytes))
	}

	// Verify Subject and Issuer are displayed, and the host name with them.
	if !strings.Contains(stdout, "Subject:") {
		t.Error("missing Subject field in spki show output")
	}
	if !strings.Contains(stdout, "Issuer:") {
		t.Error("missing Issuer field in spki show output")
	}
	if !strings.Contains(stdout, "example.com") {
		t.Error("Subject should contain example.com")
	}
}

// ---------------------------------------------------------------------------
// CLI: spki fetch (real HTTPS with SPKI pin verification)
// ---------------------------------------------------------------------------

func TestSPKIFetch(t *testing.T) {
	certFile := filepath.Join(testdataDir, "server.pem")
	keyFile := filepath.Join(testdataDir, "server.key")
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Start an HTTPS server that has the server certificate.
	serverURL := startHTTPSServer(t, certFile, keyFile, caFile)

	// SPKI fetch: connects to the HTTPS server and verifies the TLS
	// certificate's SPKI SHA-256 hash matches the expected pin.
	stdout := runCLIMustSucceed(t, "--debug", "spki", "fetch",
		"--server-url", serverURL,
		"--pin", metaSPKIPin,
	)

	// The fetched bundle must be the CA bundle.
	assertBundleMatchesCA(t, stdout, "spki fetch")

	// Parse PEM and verify it's a valid CA certificate.
	cert := parsePEMCertificate(t, []byte(stdout))
	if !cert.IsCA {
		t.Fatal("SPKI-fetched certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// CLI: fetch --method-order noise (auto-fetch via Noise_NK)
// ---------------------------------------------------------------------------

func TestAutoFetchNoise(t *testing.T) {
	caFile := filepath.Join(testdataDir, "ca.pem")
	noiseKeyFile := filepath.Join(testdataDir, "noise-static.key")

	serverPubKey, listenAddr := startNoiseServer(t, caFile, noiseKeyFile)

	// Auto-fetch with noise-only method order.
	stdout := runCLIMustSucceed(t, "--debug", "fetch",
		"--noise-addr", listenAddr,
		"--noise-server-key", serverPubKey,
		"--method-order", "noise",
	)

	assertBundleMatchesCA(t, stdout, "auto-fetch noise")
	cert := parsePEMCertificate(t, []byte(stdout))
	if !cert.IsCA {
		t.Fatal("auto-fetch noise certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// CLI: fetch --method-order dane (auto-fetch via DANE)
// ---------------------------------------------------------------------------

func TestAutoFetchDANE(t *testing.T) {
	dnsServer := "127.0.0.1:" + metaDNSPort
	certFile := filepath.Join(testdataDir, "server.pem")
	keyFile := filepath.Join(testdataDir, "server.key")
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Start an HTTPS server that has the server certificate.
	serverURL := startHTTPSServer(t, certFile, keyFile, caFile)

	// Auto-fetch with dane-only method order.
	stdout := runCLIMustSucceed(t, "--debug", "fetch",
		"--dane-hostname", metaHostname,
		"--dane-port", "8443",
		"--dane-dns-server", dnsServer,
		"--server-url", serverURL,
		"--method-order", "dane",
	)

	assertBundleMatchesCA(t, stdout, "auto-fetch dane")
	cert := parsePEMCertificate(t, []byte(stdout))
	if !cert.IsCA {
		t.Fatal("auto-fetch dane certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// CLI: fetch --method-order spki (auto-fetch via SPKI pin)
// ---------------------------------------------------------------------------

func TestAutoFetchSPKI(t *testing.T) {
	certFile := filepath.Join(testdataDir, "server.pem")
	keyFile := filepath.Join(testdataDir, "server.key")
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Start an HTTPS server that has the server certificate.
	serverURL := startHTTPSServer(t, certFile, keyFile, caFile)

	// Auto-fetch with spki-only method order.
	stdout := runCLIMustSucceed(t, "--debug", "fetch",
		"--server-url", serverURL,
		"--spki-pin", metaSPKIPin,
		"--method-order", "spki",
	)

	assertBundleMatchesCA(t, stdout, "auto-fetch spki")
	cert := parsePEMCertificate(t, []byte(stdout))
	if !cert.IsCA {
		t.Fatal("auto-fetch spki certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// CLI: --output flag (write to file instead of stdout)
// ---------------------------------------------------------------------------

func TestOutputToFile(t *testing.T) {
	certFile := filepath.Join(testdataDir, "server.pem")
	keyFile := filepath.Join(testdataDir, "server.key")
	caFile := filepath.Join(testdataDir, "ca.pem")

	// Start an HTTPS server that has the server certificate.
	serverURL := startHTTPSServer(t, certFile, keyFile, caFile)

	outFile := filepath.Join(t.TempDir(), "fetched-ca.pem")

	// Fetch via SPKI with file output.
	runCLIMustSucceed(t, "--debug", "spki", "fetch",
		"--server-url", serverURL,
		"--pin", metaSPKIPin,
		"--output", outFile,
	)

	// Verify the file was written.
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("output file not written: %v", err)
	}

	// Verify it matches the CA bundle, apart from white space at either end.
	if strings.TrimSpace(string(data)) != strings.TrimSpace(string(expectedCABundle)) {
		t.Fatalf("output file content does not match CA bundle:\n  got length: %d\n  want length: %d",
			len(data), len(expectedCABundle))
	}

	// Verify it's a valid PEM certificate.
	cert := parsePEMCertificate(t, data)
	if !cert.IsCA {
		t.Fatal("output file certificate is not a CA")
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// runCLI executes the CLI binary with the given arguments and returns stdout,
// stderr, and any error.
func runCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	t.Logf("CLI: %s %s", cliBinary, strings.Join(args, " "))

	cmd := exec.Command(cliBinary, args...)
	cmd.Dir = projectRoot

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	stderrStr := stderr.String()
	if stderrStr != "" {
		t.Logf("stderr:\n%s", stderrStr)
	}

	return stdout.String(), stderrStr, err
}

// runCLIMustSucceed executes the CLI and returns its stdout. It fails the test if
// the CLI returns an error.
func runCLIMustSucceed(t *testing.T, args ...string) string {
	t.Helper()
	stdout, stderr, err := runCLI(t, args...)
	if err != nil {
		t.Fatalf("CLI command failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	return stdout
}

// startHTTPSServer starts an HTTPS server in the test process, on a free port of
// 127.0.0.1, that serves the CA bundle at /v1/ca/bootstrap. It presents only the
// certificate in certFile. The server stops when the test ends.
// Returns the server URL (https://127.0.0.1:port).
func startHTTPSServer(t *testing.T, certFile, keyFile, caBundleFile string) string {
	t.Helper()

	caBundle, err := os.ReadFile(caBundleFile)
	if err != nil {
		t.Fatalf("reading CA bundle: %v", err)
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("loading TLS keypair: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ca/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(caBundle) //nolint:errcheck
	})

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	tlsLn := tls.NewListener(ln, tlsCfg)
	server := &http.Server{
		Handler: mux,
	}

	go server.Serve(tlsLn) //nolint:errcheck

	t.Cleanup(func() {
		server.Close()
	})

	addr := ln.Addr().String()
	return "https://" + addr
}

// startNoiseServer starts `truststrap serve` as a subprocess and waits until it
// accepts connections. The subprocess is killed when the test ends. Returns the
// public key that the server logs and its listen address.
func startNoiseServer(t *testing.T, caFile, noiseKeyFile string) (pubKey, addr string) {
	t.Helper()

	port := findFreePort(t)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)

	cmd := exec.Command(cliBinary, "--debug", "serve",
		"--bundle-file", caFile,
		"--key-file", noiseKeyFile,
		"--listen", listenAddr,
	)
	cmd.Dir = testdataDir

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("creating stderr pipe: %v", err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("starting noise server: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	})

	// Read stderr to find the public key and readiness message (slog text format).
	// The public key is logged at debug level, so the server needs --debug:
	//   time=... level=DEBUG source=... msg="server public key" key=<hex>
	//   time=... level=INFO source=... msg=listening addr=<addr>
	scanner := bufio.NewScanner(stderrPipe)
	var serverPubKey string
	ready := false
	deadline := time.After(10 * time.Second)

	for !ready {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for noise server to be ready")
		default:
		}
		if !scanner.Scan() {
			t.Fatalf("noise server stderr ended unexpectedly: %v", scanner.Err())
		}
		line := scanner.Text()
		t.Logf("serve stderr: %s", line)

		if strings.Contains(line, `msg="server public key"`) {
			serverPubKey = extractSlogValue(line, "key")
		}
		if strings.Contains(line, "msg=listening") {
			ready = true
		}
	}

	if serverPubKey == "" {
		t.Fatal("could not parse server public key from serve output")
	}

	if err := waitForPort(listenAddr, 5*time.Second); err != nil {
		t.Fatalf("noise server port not ready: %v", err)
	}

	return serverPubKey, listenAddr
}

// assertBundleMatchesCA fails the test if the CLI output is not the expected CA
// bundle PEM. White space at the start and the end is ignored.
func assertBundleMatchesCA(t *testing.T, stdout, context string) {
	t.Helper()
	if strings.TrimSpace(stdout) != strings.TrimSpace(string(expectedCABundle)) {
		t.Fatalf("%s: fetched bundle does not match CA\n  got length:  %d\n  want length: %d",
			context, len(stdout), len(expectedCABundle))
	}
}

// parsePEMCertificate decodes PEM data and parses the first certificate.
// Fails the test if the first PEM block is not a valid X.509 certificate.
func parsePEMCertificate(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("failed to decode PEM from %d bytes of data", len(data))
	}
	if block.Type != "CERTIFICATE" {
		t.Fatalf("PEM block type is %q, expected CERTIFICATE", block.Type)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse X.509 certificate: %v", err)
	}
	return cert
}

// waitForPort polls a TCP address until a connection is accepted or timeout.
func waitForPort(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("port %s not ready after %v", addr, timeout)
}

// findFreePort listens on port 0 of 127.0.0.1, closes the listener, and returns
// the port that the system assigned.
func findFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("finding free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// extractValue returns the text after prefix on the first line that contains it,
// without surrounding white space. Fails the test if no line does.
func extractValue(t *testing.T, output, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if idx := strings.Index(line, prefix); idx >= 0 {
			return strings.TrimSpace(line[idx+len(prefix):])
		}
	}
	t.Fatalf("could not find %q in output:\n%s", prefix, output)
	return ""
}

// extractSlogValue extracts the value for a given key from a slog text-format
// log line, or "" if the key is not there. Handles both quoted ("value with
// spaces") and unquoted values, but not escaped quotes inside a value.
func extractSlogValue(line, key string) string {
	needle := " " + key + "="
	idx := strings.Index(line, needle)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(needle):]
	if len(rest) == 0 {
		return ""
	}
	// Handle quoted values.
	if rest[0] == '"' {
		end := strings.Index(rest[1:], `"`)
		if end >= 0 {
			return rest[1 : end+1]
		}
		return strings.TrimSpace(rest[1:])
	}
	// Unquoted: take until next space or end of line.
	if sp := strings.IndexByte(rest, ' '); sp >= 0 {
		return rest[:sp]
	}
	return strings.TrimSpace(rest)
}

// loadMetadata parses a KEY=VALUE file into the meta variables. It returns an
// error if one of them has no value.
func loadMetadata(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	vars := map[string]*string{
		"NOISE_PUBLIC_KEY": &metaNoisePublicKey,
		"SPKI_PIN":         &metaSPKIPin,
		"DANE_EE_HASH":     &metaDANEEEHash,
		"DANE_TA_HASH":     &metaDANETAHash,
		"DNS_PORT":         &metaDNSPort,
		"HTTPS_PORT":       &metaHTTPSPort,
		"HOSTNAME":         &metaHostname,
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, value := parts[0], parts[1]
		if ptr, ok := vars[key]; ok {
			*ptr = value
		}
	}

	// Every key is required.
	for key, ptr := range vars {
		if *ptr == "" {
			return fmt.Errorf("missing required metadata key: %s", key)
		}
	}

	return nil
}

// findProjectRoot returns the nearest directory with a go.mod file, from the
// current directory upwards.
func findProjectRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}

	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not find go.mod in any parent directory")
		}
		dir = parent
	}
}
