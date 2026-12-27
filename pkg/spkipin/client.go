// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	// DefaultConnectTimeout is the default timeout for bootstrap HTTP requests.
	DefaultConnectTimeout = 10 * time.Second

	// CABundlePath is the REST API path for the bootstrap CA bundle endpoint.
	CABundlePath = "/v1/ca/bootstrap"

	// MaxResponseSize is the maximum allowed response body size (1 MB).
	MaxResponseSize = 1 << 20
)

// ClientConfig configures the SPKI-pinned TLS bootstrap client.
type ClientConfig struct {
	// ServerURL is the base URL of the xKMS server (e.g., "https://kms.example.com:8443").
	// A fetch from any other scheme fails with ErrInsecureURL.
	ServerURL string

	// SPKIPinSHA256 is the hex-encoded SHA-256 hash of the server's SPKI.
	SPKIPinSHA256 string

	// ConnectTimeout is the timeout for the HTTP request, and also bounds the
	// connect and the handshake, which can outlive a cancelled request. Defaults
	// to DefaultConnectTimeout.
	ConnectTimeout time.Duration

	// Logger for structured logging. Defaults to slog.Default().
	Logger *slog.Logger

	// BundlePath is the REST API path for the CA bundle endpoint. Default: CABundlePath.
	BundlePath string

	// Certificate is the client's own certificate and key. When set, the client
	// uses the two-sided form: it presents the certificate, and refuses a server
	// that does not ask for it. Nil means the one-sided form.
	Certificate *tls.Certificate

	// KeyExchangeGroups are the key-exchange groups to offer. Empty means the
	// standard library's default, which puts hybrid post-quantum groups first.
	KeyExchangeGroups []tls.CurveID
}

// transport builds the pinned transport of the form cfg asks for. In both forms
// ConnectTimeout bounds the connect and the handshake. The dials are nil in the
// one-sided form, which has no key to protect.
func (cfg *ClientConfig) transport() (*http.Transport, *ownedDials, error) {
	if cfg.Certificate == nil {
		tlsConfig, err := NewPinnedTLSConfig(cfg.SPKIPinSHA256, cfg.KeyExchangeGroups...)
		if err != nil {
			return nil, nil, err
		}
		return &http.Transport{
			TLSClientConfig:     tlsConfig,
			DialContext:         (&net.Dialer{Timeout: cfg.ConnectTimeout}).DialContext,
			TLSHandshakeTimeout: cfg.ConnectTimeout,
		}, nil, nil
	}
	dialer, err := NewMutualDialer(&MutualConfig{
		Certificate:       *cfg.Certificate,
		PeerPin:           cfg.SPKIPinSHA256,
		KeyExchangeGroups: cfg.KeyExchangeGroups,
	})
	if err != nil {
		return nil, nil, err
	}
	dials := newOwnedDials(dialer.DialContext, cfg.ConnectTimeout)
	return &http.Transport{DialTLSContext: dials.DialContext}, dials, nil
}

// Client fetches CA bundles from a bootstrap server using SPKI-pinned TLS.
type Client struct {
	config     *ClientConfig
	httpClient *http.Client
	dials      *ownedDials // nil in the one-sided form
	logger     *slog.Logger
}

// NewClient creates a new SPKI-pinned TLS bootstrap client.
func NewClient(cfg *ClientConfig) (*Client, error) {
	if cfg == nil {
		return nil, ErrNoPinConfigured
	}
	if cfg.SPKIPinSHA256 == "" {
		return nil, ErrNoPinConfigured
	}
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("%w: server URL is required", ErrFetchFailed)
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = DefaultConnectTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.BundlePath == "" {
		cfg.BundlePath = CABundlePath
	}

	transport, dials, err := cfg.transport()
	if err != nil {
		return nil, err
	}

	return &Client{
		config:     cfg,
		httpClient: NewHTTPSClient(transport, cfg.ConnectTimeout),
		dials:      dials,
		logger:     cfg.Logger.With("component", "spkipin_client"),
	}, nil
}

// FetchCABundle retrieves the CA certificate bundle from the server.
// storeType and algorithm are optional filters (pass empty string to skip).
func (c *Client) FetchCABundle(ctx context.Context, storeType, algorithm string) ([]byte, error) {
	url := c.config.ServerURL + c.config.BundlePath

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	q := req.URL.Query()
	if storeType != "" {
		q.Set("store_type", storeType)
	}
	if algorithm != "" {
		q.Set("algorithm", algorithm)
	}
	req.URL.RawQuery = q.Encode()

	c.logger.Debug("fetching CA bundle", "url", req.URL.String())

	resp, err := c.httpClient.Do(req) // #nosec G704 -- URL is from operator-provided config, not user input
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}
	defer resp.Body.Close()

	body, err := ReadBundleResponse(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	c.logger.Info("CA bundle fetched successfully", "size", len(body))
	return body, nil
}

// Close releases resources held by the client.
//
// In the two-sided form it also cancels every handshake that a fetch left
// running and waits for it, so nothing uses the private key of
// ClientConfig.Certificate after Close returns. A later fetch fails with an
// error that wraps net.ErrClosed.
func (c *Client) Close() error {
	if c.dials != nil {
		c.dials.close()
	}
	c.httpClient.CloseIdleConnections()
	return nil
}
