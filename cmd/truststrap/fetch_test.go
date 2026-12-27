// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

func TestBuildMethodMap(t *testing.T) {
	const url, host, pin = "https://example.com", "example.com", "aabb1122"
	for name, tc := range map[string]struct {
		opts fetchOptions
		want []string
	}{
		"no flags":            {fetchOptions{}, nil},
		"dane":                {fetchOptions{daneHostname: host, danePort: 443}, []string{"dane"}},
		"dane and DNS server": {fetchOptions{daneHostname: host, daneDNSServer: "192.0.2.1:53"}, []string{"dane"}},
		"dane and server URL": {fetchOptions{daneHostname: host, serverURL: url}, []string{"dane", "direct"}},
		"spki":                {fetchOptions{serverURL: url, spkiPin: pin}, []string{"spki", "direct"}},
		"spki without URL":    {fetchOptions{spkiPin: pin}, nil},
		"direct":              {fetchOptions{serverURL: url}, []string{"direct"}},
		"all":                 {fetchOptions{serverURL: url, daneHostname: host, spkiPin: pin}, []string{"dane", "spki", "direct"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for method := range buildMethodMap(tc.opts) {
				got = append(got, method)
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestRunFetch_NoMethodsConfigured(t *testing.T) {
	cmd := fetchCmd
	cmd.Flags().Set("server-url", "")
	cmd.Flags().Set("dane-hostname", "")
	cmd.Flags().Set("spki-pin", "")
	cmd.Flags().Set("method-order", defaultMethodOrder)

	err := runFetch(cmd, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidInput)
}

func TestFetchCmd_HasExpectedFlags(t *testing.T) {
	flags := []string{
		"server-url", "dane-hostname", "dane-port", "dane-dns-server",
		"spki-pin", "client-cert", "client-key", "method-order",
		"per-method-timeout",
	}
	for _, f := range flags {
		assert.NotNil(t, fetchCmd.Flags().Lookup(f), "missing flag: %s", f)
	}
}

func TestParseDERCerts_RealCert(t *testing.T) {
	certFile := createTestCertFile(t)
	cert, err := loadCertFromPEMFile(certFile)
	require.NoError(t, err)

	assert.IsType(t, &x509.Certificate{}, cert)
}

func TestFetchHTTPBundle_Success(t *testing.T) {
	bundleData := "-----BEGIN CERTIFICATE-----\ntest bundle\n-----END CERTIFICATE-----\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, spkipin.CABundlePath, r.URL.Path)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	ctx := context.Background()
	bundle, err := fetchHTTPBundle(ctx, server.Client(), server.URL)
	require.NoError(t, err)
	assert.Equal(t, bundleData, string(bundle))
}

func TestFetchHTTPBundle_ServerError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fetchHTTPBundle(ctx, server.Client(), server.URL)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchHTTPBundle_EmptyResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Write nothing.
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fetchHTTPBundle(ctx, server.Client(), server.URL)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

// A bundle over the limit is an error. A bundle cut at the limit would lose
// certificates without a word.
func TestFetchHTTPBundle_TooLarge(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, spkipin.MaxResponseSize+1))
	}))
	defer server.Close()

	_, err := fetchHTTPBundle(t.Context(), server.Client(), server.URL)
	require.ErrorIs(t, err, ErrFetchFailed)
	require.ErrorIs(t, err, spkipin.ErrResponseTooLarge)
}

func TestFetchDirect_RefusesTLS12(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} //#nosec G402 -- the old version is the subject
	server.StartTLS()
	defer server.Close()

	_, err := fetchDirect(t.Context(), server.URL)
	require.ErrorContains(t, err, "protocol version")
}

func TestFetchHTTPBundle_NotFound(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fetchHTTPBundle(ctx, server.Client(), server.URL)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchHTTPBundle_CancelledContext(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data"))
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := fetchHTTPBundle(ctx, server.Client(), server.URL)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchHTTPBundle_InvalidURL(t *testing.T) {
	ctx := context.Background()
	_, err := fetchHTTPBundle(ctx, http.DefaultClient, "://invalid-url")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchDirect_Success(t *testing.T) {
	bundleData := "test direct bundle"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, spkipin.CABundlePath, r.URL.Path)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	ctx := context.Background()
	bundle, err := fetchDirect(ctx, server.URL)
	require.NoError(t, err)
	assert.Equal(t, bundleData, string(bundle))
}

func TestFetchDirect_ServerError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fetchDirect(ctx, server.URL)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchDirect_ConnectionRefused(t *testing.T) {
	ctx := context.Background()
	_, err := fetchDirect(ctx, "https://127.0.0.1:1") // Port 1 is unlikely to be listening
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestRunFetch_DirectSuccess(t *testing.T) {
	bundleData := "test direct fetch bundle"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	// Save and restore the global outputFile.
	oldOutputFile := outputFile
	outputFile = ""
	defer func() { outputFile = oldOutputFile }()

	cmd := fetchCmd
	cmd.Flags().Set("server-url", server.URL)
	cmd.Flags().Set("dane-hostname", "")
	cmd.Flags().Set("spki-pin", "")
	cmd.Flags().Set("method-order", "direct")

	err := runFetch(cmd, nil)
	assert.NoError(t, err)
}

func TestRunFetch_AllMethodsFail(t *testing.T) {
	// Use a server that always returns an error.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	cmd := fetchCmd
	cmd.Flags().Set("server-url", server.URL)
	cmd.Flags().Set("dane-hostname", "")
	cmd.Flags().Set("spki-pin", "")
	cmd.Flags().Set("method-order", "direct")

	err := runFetch(cmd, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestRunFetch_SkipsUnconfiguredMethods(t *testing.T) {
	bundleData := "test fallback bundle"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	oldOutputFile := outputFile
	outputFile = ""
	defer func() { outputFile = oldOutputFile }()

	cmd := fetchCmd
	cmd.Flags().Set("server-url", server.URL)
	cmd.Flags().Set("dane-hostname", "")
	cmd.Flags().Set("spki-pin", "")
	// DANE and spki are not configured -- only direct will run.
	cmd.Flags().Set("method-order", defaultMethodOrder)

	err := runFetch(cmd, nil)
	assert.NoError(t, err)
}

func TestFetchDANE_NoTLSARecords(t *testing.T) {
	ctx := context.Background()
	// Use a DNS server that doesn't have TLSA records -- system resolver fallback.
	_, err := fetchDANE(ctx, "", "nonexistent.example.invalid", 443, "")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestFetchSPKI_InvalidPinHex(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("bundle"))
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fetchSPKI(ctx, server.URL, "not-hex", "", "")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestBuildMethodMap_ClosuresExecute(t *testing.T) {
	// Build a method map with all methods configured and execute each closure
	// to ensure the closure bodies themselves are covered.
	methods := buildMethodMap(fetchOptions{
		serverURL:    "https://127.0.0.1:1", // unreachable
		daneHostname: "nonexistent.example.invalid",
		danePort:     443,
		spkiPin:      "not-hex",
	})

	ctx := context.Background()

	// Execute each closure. They should all fail (connection refused, DNS error, etc.)
	// but the closure body code is exercised.
	if fn, ok := methods["dane"]; ok {
		_, err := fn(ctx)
		assert.Error(t, err)
	}
	if fn, ok := methods["spki"]; ok {
		_, err := fn(ctx)
		assert.Error(t, err)
	}
	if fn, ok := methods["direct"]; ok {
		_, err := fn(ctx)
		assert.Error(t, err)
	}
}

func TestFetchSPKI_ConnectionRefused(t *testing.T) {
	ctx := context.Background()
	validPin := "0000000000000000000000000000000000000000000000000000000000000000"
	_, err := fetchSPKI(ctx, "https://127.0.0.1:1", validPin, "", "")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestRunFetch_NegativeTimeout(t *testing.T) {
	cmd := fetchCmd
	cmd.Flags().Set("server-url", "https://example.com")
	cmd.Flags().Set("per-method-timeout", "-1s")
	defer cmd.Flags().Set("per-method-timeout", "15s") // reset for other tests

	err := runFetch(cmd, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidInput)
}

func TestFetchSPKI_ValidPinConnectionFailed(t *testing.T) {
	ctx := context.Background()
	// Valid 32-byte hex pin, unreachable server.
	validPin := "0000000000000000000000000000000000000000000000000000000000000000"
	_, err := fetchSPKI(ctx, "https://127.0.0.1:1", validPin, "", "")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFetchFailed)
}

func TestRunFetch_MultipleMethodsWithFallthrough(t *testing.T) {
	// Configure both dane (will fail on DNS) and direct (will succeed).
	bundleData := "test multi-method bundle"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	oldOutputFile := outputFile
	outputFile = ""
	defer func() { outputFile = oldOutputFile }()

	cmd := fetchCmd
	cmd.Flags().Set("server-url", server.URL)
	cmd.Flags().Set("dane-hostname", "nonexistent.example.invalid")
	cmd.Flags().Set("dane-port", "443")
	cmd.Flags().Set("spki-pin", "")
	cmd.Flags().Set("method-order", "dane,direct")
	cmd.Flags().Set("per-method-timeout", "15s")

	err := runFetch(cmd, nil)
	assert.NoError(t, err)
}

func TestRunFetch_OutputToFile(t *testing.T) {
	bundleData := "test file output bundle"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(bundleData))
	}))
	defer server.Close()

	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "bundle.pem")

	oldOutputFile := outputFile
	outputFile = tmpFile
	defer func() { outputFile = oldOutputFile }()

	cmd := fetchCmd
	cmd.Flags().Set("server-url", server.URL)
	cmd.Flags().Set("dane-hostname", "")
	cmd.Flags().Set("spki-pin", "")
	cmd.Flags().Set("method-order", "direct")
	cmd.Flags().Set("per-method-timeout", "15s")

	err := runFetch(cmd, nil)
	require.NoError(t, err)

	data, err := os.ReadFile(tmpFile)
	require.NoError(t, err)
	assert.Equal(t, bundleData, string(data))
}
