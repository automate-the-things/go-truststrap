// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"bytes"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// get sends one request to a handler over provider.
func get(t *testing.T, provider staticProvider, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	handler, err := NewHandler(&HandlerConfig{BundleProvider: provider, Logger: discardLogger()})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))
	return rec
}

func TestHandler_ServesTheBundle(t *testing.T) {
	want := certificatePEM(testCA)
	rec := get(t, staticProvider{bundle: want}, http.MethodGet, DefaultBundlePath)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, contentTypePEMCertChain, rec.Header().Get("Content-Type"))
	assert.Equal(t, string(want), rec.Body.String())
}

func TestHandler_Filters(t *testing.T) {
	provider := staticProvider{bundle: certificatePEM(testCA)}
	for name, tc := range map[string]struct {
		query, message string
		status         int
	}{
		"algorithm":               {"algorithm=ECDSA", "", http.StatusOK},
		"algorithm in lower case": {"algorithm=ecdsa", "", http.StatusOK},
		"store type in any case":  {"store_type=RoOt", "", http.StatusOK},
		"no match":                {"algorithm=rsa", "no certificate matches the filter", http.StatusNotFound},
		"unknown algorithm":       {"algorithm=ecdsa256", `unknown algorithm "ecdsa256"`, http.StatusBadRequest},
		"unknown store type":      {"store_type=roots", `unknown store type "roots"`, http.StatusBadRequest},
		"empty value":             {"algorithm=", `unknown algorithm ""`, http.StatusBadRequest},
		"given twice":             {"algorithm=ECDSA&algorithm=RSA", "more than one algorithm", http.StatusBadRequest},
		"broken escape":           {"algorithm=%zz", "malformed query", http.StatusBadRequest},
		"broken escape in a name": {"%zz=root&algorithm=ECDSA", "malformed query", http.StatusBadRequest},
		"semicolon":               {"store_type=leaf;algorithm=RSA", "malformed query", http.StatusBadRequest},
		"another parameter":       {"x=1", "", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			rec := get(t, provider, http.MethodGet, DefaultBundlePath+"?"+tc.query)
			assert.Equal(t, tc.status, rec.Code)
			if tc.message != "" {
				assert.Equal(t, tc.message, strings.TrimSpace(rec.Body.String()))
			}
		})
	}
}

func TestHandler_OtherMethodsAndPaths(t *testing.T) {
	provider := staticProvider{bundle: certificatePEM(testCA)}
	assert.Equal(t, http.StatusMethodNotAllowed, get(t, provider, http.MethodPost, DefaultBundlePath).Code)
	assert.Equal(t, http.StatusNotFound, get(t, provider, http.MethodGet, "/").Code)
}

// The client reads why there is no bundle, and never the server's own detail.
func TestHandler_BundleErrorsAreReadable(t *testing.T) {
	for name, tc := range map[string]struct {
		provider staticProvider
		message  string
	}{
		"provider fails": {staticProvider{err: errors.New("open /secret/path")}, "the CA bundle is unavailable"},
		"empty":          {staticProvider{}, "the CA bundle is unavailable"},
		"does not parse": {staticProvider{bundle: pem.EncodeToMemory(&pem.Block{Type: pemCertificateType, Bytes: []byte("x")})},
			"the CA bundle is unavailable"},
		"over the limit": {staticProvider{bundle: oversizedBundle()}, "the CA bundle is over the limit of 1048576 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := get(t, tc.provider, http.MethodGet, DefaultBundlePath)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Equal(t, tc.message, strings.TrimSpace(rec.Body.String()))
		})
	}
}

func oversizedBundle() []byte {
	one := certificatePEM(testCA)
	return bytes.Repeat(one, spkipin.MaxResponseSize/len(one)+1)
}

func TestNewHandler_Invalid(t *testing.T) {
	_, err := NewHandler(nil)
	require.ErrorIs(t, err, ErrInvalidConfig)
	_, err = NewHandler(&HandlerConfig{})
	require.ErrorIs(t, err, ErrInvalidConfig)
	for _, path := range []string{"v1", "/", "/a/", "/a//b", "/{x}", "/a b", "/a?b"} {
		_, err = NewHandler(&HandlerConfig{BundleProvider: staticProvider{}, BundlePath: path})
		require.ErrorIs(t, err, ErrInvalidConfig, path)
	}
}

func TestLoadBundle(t *testing.T) {
	cert := certificatePEM(testCA)
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret")})

	got, err := LoadBundle(t.Context(), staticProvider{bundle: append(secret, cert...)})
	require.NoError(t, err)
	assert.Equal(t, string(cert), string(got), "only certificates are served")

	cause := errors.New("cause")
	for name, tc := range map[string]struct {
		provider staticProvider
		want     error
	}{
		"provider fails": {staticProvider{err: cause}, ErrBundleUnavailable},
		"the cause":      {staticProvider{err: cause}, cause},
		"empty":          {staticProvider{}, ErrBundleEmpty},
		"over the limit": {staticProvider{bundle: oversizedBundle()}, ErrBundleTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadBundle(t.Context(), tc.provider)
			require.ErrorIs(t, err, tc.want)
			assert.NotEmpty(t, err.Error())
		})
	}
	_, err = LoadBundle(t.Context(), nil)
	require.ErrorIs(t, err, ErrInvalidConfig)
}
