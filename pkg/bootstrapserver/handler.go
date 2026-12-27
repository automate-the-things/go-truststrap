// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"context"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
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
// algorithm select certificates, ignoring case. A query that does not parse, an
// unknown or empty value and a filter given twice are answered with 400, and a
// filter that matches nothing with 404.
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
	if provider == nil {
		return nil, &Error{Kind: ErrInvalidConfig, Detail: "a bundle provider is required"}
	}
	source, err := truststrap.NewEmbeddedBootstrapper(wholeProvider{provider})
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

// wholeProvider refuses a bundle with a block that is cut off or damaged. The
// embedded method would leave that block out.
type wholeProvider struct{ truststrap.BundleProvider }

func (p wholeProvider) CABundle() ([]byte, error) {
	data, err := p.BundleProvider.CABundle()
	if err != nil {
		return nil, err
	}
	return data, spkipin.CheckPEM(data)
}

// bundleHandler serves the CA bundle.
type bundleHandler struct {
	provider truststrap.BundleProvider
	logger   *slog.Logger
}

// The accepted values of each filter, in lower case, and the spelling that the
// embedded method matches.
var (
	storeTypes = map[string]string{
		"root": "root", "intermediate": "intermediate", "leaf": "leaf", "end-entity": "end-entity"}
	algorithms = map[string]string{"rsa": "RSA", "ecdsa": "ECDSA", "ed25519": "Ed25519", "dsa": "DSA"}
)

// parseFilters reads the filters of a request. A filter that is not understood
// must not widen or empty the answer, so everything but one known value per
// filter is an error, whose text is for the client.
func parseFilters(rawQuery string) (*truststrap.CABundleRequest, error) {
	// URL.Query would leave out a pair that does not parse.
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("malformed query")
	}
	storeType, err := filterValue(query[queryStoreType], "store type", storeTypes)
	if err != nil {
		return nil, err
	}
	algorithm, err := filterValue(query[queryAlgorithm], "algorithm", algorithms)
	if err != nil {
		return nil, err
	}
	return &truststrap.CABundleRequest{StoreType: storeType, Algorithm: algorithm}, nil
}

// filterValue returns the value of one filter as known spells it, or "" if the
// filter is not given.
func filterValue(values []string, name string, known map[string]string) (string, error) {
	switch len(values) {
	case 0:
		return "", nil
	case 1:
		if value, ok := known[strings.ToLower(values[0])]; ok {
			return value, nil
		}
		return "", errors.New("unknown " + name + " " + strconv.Quote(values[0]))
	default:
		return "", errors.New("more than one " + name)
	}
}

// ServeHTTP answers one bundle request.
func (h *bundleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, err := parseFilters(r.URL.RawQuery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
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
	if _, err := w.Write(bundle); err != nil { //#nosec G705 -- PEM made from parsed certificates, sent as PEM
		h.logger.Warn("sending the CA bundle failed", "remote", r.RemoteAddr, "error", err)
		return
	}
	h.logger.Debug("CA bundle served", "remote", r.RemoteAddr, "size", len(bundle))
}

// refuse answers a request that the server has no bundle for. The cause goes to
// the log only, because it can name the server's files.
func (h *bundleHandler) refuse(w http.ResponseWriter, r *http.Request, err error) {
	h.logger.Error("CA bundle request failed", "remote", r.RemoteAddr, "error", err)
	message := "the CA bundle is unavailable"
	if errors.Is(err, ErrBundleTooLarge) {
		message = "the CA bundle is over the limit of " + strconv.Itoa(spkipin.MaxResponseSize) + " bytes"
	}
	http.Error(w, message, http.StatusInternalServerError)
}
