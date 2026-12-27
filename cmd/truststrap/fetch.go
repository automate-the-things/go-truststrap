// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

const (
	// defaultPerMethodTimeout is the default timeout for each bootstrap method.
	defaultPerMethodTimeout = 15 * time.Second

	// defaultMethodOrder is the default priority order for auto-fetch.
	defaultMethodOrder = "dane,spki,direct"

	// methodSPKI is the name of the one method that uses the client's identity.
	methodSPKI = "spki"
)

// fetchMethod is a function type for bootstrap method implementations.
type fetchMethod func(ctx context.Context) ([]byte, error)

var fetchCmd = &cobra.Command{
	Use:   cmdFetch,
	Short: "Auto-fetch CA bundle using configured methods",
	Long: `Automatically try bootstrap methods in priority order to fetch the CA
certificate bundle. Each configured method is tried in sequence; the first
method that succeeds returns the bundle.

Default method order: dane, spki, direct

Methods are only attempted if their required flags are provided:
  dane:   --dane-hostname (and optionally --dane-dns-server, --dane-port)
  spki:   --server-url and --spki-pin (and, for two-sided pinning,
          --client-cert and --client-key)
  direct: --server-url (plain HTTPS, system trust store)`,
	RunE: runFetch,
}

func init() {
	fetchCmd.Flags().String("server-url", "", "server URL for SPKI/direct fetch (e.g., https://kms.example.com:8443)")
	fetchCmd.Flags().String("dane-hostname", "", "hostname for DANE/TLSA verification")
	fetchCmd.Flags().Int("dane-port", 443, "port for DANE/TLSA verification")
	fetchCmd.Flags().String("dane-dns-server", "", "DNS server for DANE lookups (e.g., 8.8.8.8:53)")
	fetchCmd.Flags().String("spki-pin", "", "hex-encoded SHA-256 SPKI pin of server certificate")
	addClientIdentityFlags(fetchCmd)
	fetchCmd.Flags().String("method-order", defaultMethodOrder, "comma-separated method priority order")
	fetchCmd.Flags().Duration("per-method-timeout", defaultPerMethodTimeout, "timeout per bootstrap method")
}

func runFetch(cmd *cobra.Command, args []string) error {
	var opts fetchOptions
	opts.serverURL, _ = cmd.Flags().GetString("server-url")
	opts.daneHostname, _ = cmd.Flags().GetString("dane-hostname")
	opts.danePort, _ = cmd.Flags().GetInt("dane-port")
	opts.daneDNSServer, _ = cmd.Flags().GetString("dane-dns-server")
	opts.spkiPin, _ = cmd.Flags().GetString("spki-pin")
	var err error
	if opts.clientCert, opts.clientKey, err = clientIdentityFlags(cmd); err != nil {
		return err
	}
	methodOrder, _ := cmd.Flags().GetString("method-order")
	perMethodTimeout, _ := cmd.Flags().GetDuration("per-method-timeout")
	if perMethodTimeout <= 0 {
		return fmt.Errorf("%w: --per-method-timeout must be positive", ErrInvalidInput)
	}

	methods := strings.Split(methodOrder, ",")
	if len(methods) == 0 {
		return fmt.Errorf("%w: --method-order must contain at least one method", ErrInvalidInput)
	}

	// Build method dispatch map with configured methods.
	available := buildMethodMap(opts)

	configured, usesIdentity := 0, false
	for _, m := range methods {
		m = strings.TrimSpace(m)
		if _, ok := available[m]; ok {
			configured++
			usesIdentity = usesIdentity || m == methodSPKI
		}
	}
	if opts.clientCert != "" && !usesIdentity {
		return commandFailure("runFetch", ErrInvalidInput, "--"+flagClientCert+" and --"+flagClientKey+
			" need the spki method: give --server-url and --spki-pin, and keep spki in --method-order")
	}

	if configured == 0 {
		return fmt.Errorf("%w: no bootstrap methods configured; provide flags for at least one method "+
			"(--dane-hostname, --spki-pin + --server-url, or --server-url for direct)",
			ErrInvalidInput)
	}

	slog.Info("auto-fetch starting", "configured_methods", configured, "method_order", methodOrder)

	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	var lastErr error
	for _, m := range methods {
		m = strings.TrimSpace(m)
		fn, ok := available[m]
		if !ok {
			continue
		}

		slog.Info("trying method", "method", m)

		ctx, cancel := context.WithTimeout(sigCtx, perMethodTimeout)
		bundle, err := fn(ctx)
		cancel()

		if err != nil {
			slog.Warn("method failed", "method", m, "error", err)
			lastErr = err
			continue
		}

		slog.Info("method succeeded", "method", m, "bytes", len(bundle))
		return writeOutput(bundle)
	}

	return fmt.Errorf("%w: all methods exhausted; last error: %w", ErrFetchFailed, lastErr)
}

// fetchOptions holds the flags that say which methods can run and how.
type fetchOptions struct {
	serverURL     string
	daneHostname  string
	danePort      int
	daneDNSServer string
	spkiPin       string
	clientCert    string
	clientKey     string
}

// buildMethodMap constructs the available method dispatch map based on which
// flags were provided. Only methods with sufficient configuration are included.
func buildMethodMap(opts fetchOptions) map[string]fetchMethod {
	methods := make(map[string]fetchMethod)

	// DANE method: requires hostname.
	if opts.daneHostname != "" {
		methods["dane"] = func(ctx context.Context) ([]byte, error) {
			return fetchDANE(ctx, opts.serverURL, opts.daneHostname, uint16(opts.danePort), opts.daneDNSServer)
		}
	}

	// SPKI method: requires server URL and pin.
	if opts.serverURL != "" && opts.spkiPin != "" {
		methods[methodSPKI] = func(ctx context.Context) ([]byte, error) {
			return fetchSPKI(ctx, opts.serverURL, opts.spkiPin, opts.clientCert, opts.clientKey)
		}
	}

	// Direct method: requires server URL.
	if opts.serverURL != "" {
		methods["direct"] = func(ctx context.Context) ([]byte, error) {
			return fetchDirect(ctx, opts.serverURL)
		}
	}

	return methods
}

// daneServerURL returns the URL a DANE fetch goes to: serverURL, or the one of
// hostname and port if serverURL is empty. It refuses a URL that is not https,
// so that the caller finds out before the DNS query.
func daneServerURL(serverURL, hostname string, port int) (string, error) {
	if serverURL == "" {
		serverURL = fmt.Sprintf("https://%s:%d", hostname, port)
	}
	if err := spkipin.CheckServerURL(serverURL); err != nil {
		return "", commandWrap("daneServerURL", ErrFetchFailed, err)
	}
	return serverURL, nil
}

// fetchDANE retrieves a CA bundle after DANE/TLSA verification. It resolves
// TLSA records, connects to the server, verifies the TLS certificate against
// the TLSA records, and returns the CA bundle from the bootstrap endpoint.
func fetchDANE(ctx context.Context, serverURL, hostname string, port uint16, dnsServer string) ([]byte, error) {
	serverURL, err := daneServerURL(serverURL, hostname, int(port))
	if err != nil {
		return nil, err
	}

	resolverCfg := &dane.ResolverConfig{
		Server: dnsServer,
	}

	resolver, err := dane.NewResolver(resolverCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	slog.Debug("resolving TLSA records", "hostname", hostname, "port", port)

	records, err := resolver.LookupTLSA(ctx, hostname, port)
	if err != nil {
		return nil, fmt.Errorf("%w: TLSA lookup: %w", ErrFetchFailed, err)
	}

	slog.Debug("resolved TLSA records", "count", len(records))

	// Connect with a TLS config whose sole verifier is DANE/TLSA validation
	// of the presented chain (RFC 7671).
	tlsCfg, err := dane.NewVerifiedTLSConfigFromRecords(records, hostname)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	httpClient := spkipin.NewHTTPSClient(&http.Transport{
		TLSClientConfig: tlsCfg,
	}, 0) // the context carries the timeout
	defer httpClient.CloseIdleConnections()

	return fetchHTTPBundle(ctx, httpClient, serverURL)
}

// fetchSPKI retrieves a CA bundle using SPKI-pinned TLS verification.
// The client certificate and key files select the two-sided form; empty paths
// select the one-sided form.
func fetchSPKI(ctx context.Context, serverURL, pinHex, certFile, keyFile string) ([]byte, error) {
	slog.Debug("connecting with SPKI pin", "url", serverURL)

	cert, key, err := loadClientIdentity(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if key != nil {
		// The client is closed first, so no handshake uses the key any more.
		defer key.Destroy()
	}

	client, err := spkipin.NewClient(&spkipin.ClientConfig{
		ServerURL:     serverURL,
		SPKIPinSHA256: pinHex,
		Certificate:   cert,
		Logger:        slog.Default(),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}
	defer client.Close()

	bundle, err := client.FetchCABundle(ctx, "", "")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	return bundle, nil
}

// fetchDirect retrieves a CA bundle via plain HTTPS with standard
// certificate verification against the system trust store, matching the
// semantics of truststrap.DirectBootstrapper. It provides no verification
// beyond WebPKI and should only be used as a last resort.
func fetchDirect(ctx context.Context, serverURL string) ([]byte, error) {
	slog.Debug("direct HTTPS fetch (system trust store)", "url", serverURL)

	httpClient := spkipin.NewHTTPSClient(&http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
		},
	}, 0) // the context carries the timeout
	defer httpClient.CloseIdleConnections()

	return fetchHTTPBundle(ctx, httpClient, serverURL)
}

// fetchHTTPBundle performs an HTTP GET to the bootstrap CA bundle endpoint
// and returns the response body. client comes from spkipin.NewHTTPSClient.
func fetchHTTPBundle(ctx context.Context, client *http.Client, serverURL string) ([]byte, error) {
	url := serverURL + spkipin.CABundlePath

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	slog.Debug("fetching CA bundle", "url", url)

	resp, err := client.Do(req) // #nosec G704 -- URL is from operator-provided config, not user input
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}
	defer resp.Body.Close()

	body, err := spkipin.ReadBundleResponse(resp)
	if err != nil {
		return nil, commandWrap("fetchHTTPBundle", ErrFetchFailed, err)
	}
	return body, nil
}
