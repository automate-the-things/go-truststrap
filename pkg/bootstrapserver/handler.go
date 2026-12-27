// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"context"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

const (
	// DefaultBundlePath is the path the CA bundle is served at.
	DefaultBundlePath = spkipin.CABundlePath

	// contentTypePEMCertChain is the media type of the bundle.
	contentTypePEMCertChain = "application/pem-certificate-chain"

	// pemCertificateType is the PEM block type of an X.509 certificate.
	pemCertificateType = "CERTIFICATE"

	// The query parameters that carry the client's filters.
	queryStoreType = "store_type"
	queryAlgorithm = "algorithm"
)

// HandlerConfig configures NewHandler.
type HandlerConfig struct {
	// BundleProvider gives the CA bundle as PEM. It is called once per request,
	// from several goroutines at once. Required.
	BundleProvider truststrap.BundleProvider

	// BundlePath is the path the bundle is served at. Default:
	// DefaultBundlePath.
	BundlePath string

	// Logger receives the reason of every failed request. Default:
	// slog.Default().
	Logger *slog.Logger
}

// NewHandler returns the server's one HTTP handler. It answers GET on the
// bundle path with the bundle as PEM. The query parameters store_type and
// algorithm select certificates, ignoring case; an unknown value is answered
// with 400 and a filter that matches nothing with 404.
//
// Every error is a status and a line of text, never a bundle cut short. The
// handler does not authenticate the client: that is the TLS configuration's
// work.
func NewHandler(cfg *HandlerConfig) (http.Handler, error) {
	if cfg == nil || cfg.BundleProvider == nil {
		return nil, &Error{Kind: ErrInvalidConfig, Detail: "a bundle provider is required"}
	}
	bundlePath := cfg.BundlePath
	if bundlePath == "" {
		bundlePath = DefaultBundlePath
	}
	if !validPath(bundlePath) {
		return nil, &Error{Kind: ErrInvalidConfig, Detail: "bundle path " + strconv.Quote(bundlePath)}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	mux := http.NewServeMux()
	mux.Handle(http.MethodGet+" "+bundlePath, &bundleHandler{provider: cfg.BundleProvider, logger: logger})
	return mux, nil
}

// validPath reports whether p names exactly one resource: absolute, in its
// clean form, and free of what http.ServeMux reads as a pattern.
func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && p != "/" && path.Clean(p) == p &&
		!strings.ContainsAny(p, "{}%?# \t\r\n")
}

// LoadBundle reads the bundle from provider and returns it as the server sends
// it: its certificates and nothing else. A caller uses it at startup to find
// out that it has no bundle to serve.
func LoadBundle(ctx context.Context, provider truststrap.BundleProvider) ([]byte, error) {
	bundle, err := loadBundle(ctx, provider, nil)
	if err != nil {
		return nil, err
	}
	if len(bundle) == 0 {
		return nil, &Error{Kind: ErrBundleEmpty}
	}
	return bundle, nil
}

// loadBundle returns the certificates req selects, as PEM. The PEM is encoded
// again from the parsed certificates, so that a private key or a comment in the
// provider's file is never sent.
func loadBundle(ctx context.Context, provider truststrap.BundleProvider, req *truststrap.CABundleRequest) ([]byte, error) {
	source, err := truststrap.NewEmbeddedBootstrapper(provider)
	if err != nil {
		return nil, &Error{Kind: ErrInvalidConfig, Err: err}
	}
	resp, err := source.FetchCABundle(ctx, req)
	if err != nil {
		return nil, &Error{Kind: ErrBundleUnavailable, Err: err}
	}

	var bundle []byte
	for _, der := range resp.Certificates {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: pemCertificateType, Bytes: der})...)
	}
	if len(bundle) > spkipin.MaxResponseSize {
		return nil, &Error{Kind: ErrBundleTooLarge,
			Detail: strconv.Itoa(len(bundle)) + " bytes, limit " + strconv.Itoa(spkipin.MaxResponseSize)}
	}
	return bundle, nil
}

// bundleHandler serves the CA bundle.
type bundleHandler struct {
	provider truststrap.BundleProvider
	logger   *slog.Logger
}

// ServeHTTP answers one bundle request.
func (h *bundleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	req := &truststrap.CABundleRequest{
		StoreType: query.Get(queryStoreType),
		Algorithm: query.Get(queryAlgorithm),
	}

	bundle, err := loadBundle(r.Context(), h.provider, req)
	if err != nil {
		h.refuse(w, r, err)
		return
	}
	if len(bundle) == 0 {
		if req.StoreType != "" || req.Algorithm != "" {
			http.Error(w, "no certificate matches the filter", http.StatusNotFound)
			return
		}
		h.refuse(w, r, &Error{Kind: ErrBundleEmpty})
		return
	}

	w.Header().Set("Content-Type", contentTypePEMCertChain)
	w.Header().Set("Content-Length", strconv.Itoa(len(bundle)))
	if _, err := w.Write(bundle); err != nil {
		h.logger.Warn("sending the CA bundle failed", "remote", r.RemoteAddr, "error", err)
		return
	}
	h.logger.Debug("CA bundle served", "remote", r.RemoteAddr, "size", len(bundle))
}

// refuse answers a failed request. The client learns what it asked wrongly, or
// that the server has no bundle it can send; the cause goes to the log, because
// it can name the server's files.
func (h *bundleHandler) refuse(w http.ResponseWriter, r *http.Request, err error) {
	var unknown *truststrap.UnknownFilterError
	if errors.As(err, &unknown) {
		http.Error(w, "unknown "+unknown.Filter+" "+strconv.Quote(unknown.Value), http.StatusBadRequest)
		return
	}

	h.logger.Error("CA bundle request failed", "remote", r.RemoteAddr, "error", err)
	message := "the CA bundle is unavailable"
	if errors.Is(err, ErrBundleTooLarge) {
		message = "the CA bundle is over the limit of " + strconv.Itoa(spkipin.MaxResponseSize) + " bytes"
	}
	http.Error(w, message, http.StatusInternalServerError)
}
