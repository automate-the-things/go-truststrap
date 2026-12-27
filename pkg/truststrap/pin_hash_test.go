// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package truststrap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// startPinHashServer serves a bundle over TLS and returns its host and port.
func startPinHashServer(t *testing.T) (server *httptest.Server, host string, port int) {
	t.Helper()
	bundle := newTestCertBundle(t)
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bundle.combinedPEM)
	}))
	t.Cleanup(server.Close)
	host, port, err := hostPortFromURL(server.URL)
	require.NoError(t, err)
	return server, host, port
}

func serverPinUnder(t *testing.T, server *httptest.Server, hash spkipin.Hash) string {
	t.Helper()
	pin, err := spkipin.ComputePin(server.Certificate(), hash)
	require.NoError(t, err)
	return pin.String()
}

func newPinHashTOFU(t *testing.T, server *httptest.Server, store PinStore, hash spkipin.Hash, allowed ...spkipin.Hash) *TOFUBootstrapper {
	t.Helper()
	b, err := NewTOFUBootstrapper(&TOFUConfig{
		ServerURL: server.URL, PinStore: store, PinHash: hash, AllowedHashes: allowed, Logger: newTestLogger()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

func TestTOFU_EachHash(t *testing.T) {
	for _, hash := range spkipin.Hashes() {
		t.Run(string(hash), func(t *testing.T) {
			server, host, port := startPinHashServer(t)
			store := NewMemoryPinStore()
			b := newPinHashTOFU(t, server, store, hash)
			for range 2 { // the capture, then the stored pin
				_, err := b.FetchCABundle(t.Context(), nil)
				require.NoError(t, err)
			}
			pin, err := store.Get(t.Context(), host, port)
			require.NoError(t, err)
			assert.Equal(t, serverPinUnder(t, server, hash), pin.SPKI())
			assert.Equal(t, hash == spkipin.SHA256, pin.SPKISHA256 != "")
			assert.Equal(t, hash == spkipin.SHA256, pin.SPKIPin == "")

			// Another server on the same address: its key is not the pinned one.
			other := newPinHashStore(t, host, port, strings.Repeat("0", 2), hash)
			_, err = newPinHashTOFU(t, server, other, hash).FetchCABundle(t.Context(), nil)
			require.ErrorIs(t, err, spkipin.ErrSPKIPinMismatch)
		})
	}
}

// newPinHashStore returns a store with a pin whose digest repeats fill.
func newPinHashStore(t *testing.T, host string, port int, fill string, hash spkipin.Hash) PinStore {
	t.Helper()
	size := map[spkipin.Hash]int{spkipin.SHA256: 32, spkipin.SHA384: 48, spkipin.SHA512: 64}[hash]
	store := NewMemoryPinStore()
	require.NoError(t, store.Put(t.Context(), &Pin{
		Host: host, Port: port, SPKIPin: string(hash) + ":" + strings.Repeat(fill, size)}))
	return store
}

// jsonPinStore is a store that kept its pin as JSON, as a caller's store does.
type jsonPinStore struct {
	PinStore
	data string
}

func (s jsonPinStore) Get(context.Context, string, int) (*Pin, error) {
	pin := &Pin{}
	return pin, json.Unmarshal([]byte(s.data), pin)
}

// The record is what the release before the hash was a setting wrote.
func TestTOFU_PinStoredBeforeTheHashWasASetting(t *testing.T) {
	server, host, port := startPinHashServer(t)
	record := `{"host":"` + host + `","port":` + strconv.Itoa(port) +
		`,"spki_sha256":"` + spkiPinForServerCert(t, server) +
		`","cert_fingerprint":"","first_seen":"2026-01-01T00:00:00Z","source":"tofu"}`

	// A capture hash that was changed later does not concern a stored pin.
	for _, hash := range []spkipin.Hash{"", spkipin.SHA512} {
		b := newPinHashTOFU(t, server, jsonPinStore{NewMemoryPinStore(), record}, hash)
		_, err := b.FetchCABundle(t.Context(), nil)
		require.NoError(t, err)
	}
}

func TestPin_JSONOfASHA256PinIsUnchanged(t *testing.T) {
	data, err := json.Marshal(&Pin{Host: "h", Port: 1, SPKISHA256: strings.Repeat("ab", 32)})
	require.NoError(t, err)
	assert.Contains(t, string(data), `"spki_sha256":"abab`)
	assert.NotContains(t, string(data), "spki_pin")
}

// A stored pin under a refused hash is refused. It is not captured again.
func TestTOFU_StoredPinOutsideTheList(t *testing.T) {
	server, host, port := startPinHashServer(t)
	store := NewMemoryPinStore()
	require.NoError(t, store.Put(t.Context(), &Pin{Host: host, Port: port, SPKISHA256: spkiPinForServerCert(t, server)}))

	b := newPinHashTOFU(t, server, store, spkipin.SHA384, spkipin.SHA384)
	_, err := b.FetchCABundle(t.Context(), nil)
	var refused *spkipin.HashNotAllowedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, spkipin.SHA256, refused.Hash)

	pin, err := store.Get(t.Context(), host, port)
	require.NoError(t, err)
	assert.Equal(t, spkiPinForServerCert(t, server), pin.SPKISHA256)
}

func TestNewTOFUBootstrapper_PinHash(t *testing.T) {
	for name, tc := range map[string]struct {
		hash    spkipin.Hash
		allowed []spkipin.Hash
		want    error
	}{
		"unknown":                  {"MD5", nil, spkipin.ErrUnknownHash},
		"outside the list":         {spkipin.SHA512, []spkipin.Hash{spkipin.SHA384}, spkipin.ErrHashNotAllowed},
		"default outside the list": {"", []spkipin.Hash{spkipin.SHA384}, spkipin.ErrHashNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewTOFUBootstrapper(&TOFUConfig{
				ServerURL: "https://localhost", PinStore: NewMemoryPinStore(), PinHash: tc.hash, AllowedHashes: tc.allowed})
			require.ErrorIs(t, err, ErrInvalidConfig)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestMemoryPinStore_StatedHash(t *testing.T) {
	store := NewMemoryPinStore()
	put := func(sha256, stated string) (*Pin, error) {
		if err := store.Put(t.Context(), &Pin{Host: "h", Port: 443, SPKISHA256: sha256, SPKIPin: stated}); err != nil {
			return nil, err
		}
		return store.Get(t.Context(), "h", 443)
	}
	digest256, digest384 := strings.Repeat("AB", 32), strings.Repeat("AB", 48)

	pin, err := put("", "SHA-384:"+digest384)
	require.NoError(t, err)
	assert.Equal(t, "SHA-384:"+strings.ToLower(digest384), pin.SPKI())

	// A SHA-256 pin has one stored form, whichever field it came in.
	pin, err = put("", "SHA-256:"+digest256)
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(digest256), pin.SPKISHA256)
	assert.Empty(t, pin.SPKIPin)

	for name, tc := range map[string]struct {
		sha256, stated string
		want           error
	}{
		"unknown hash":                      {"", "MD5:abcd", spkipin.ErrUnknownHash},
		"wrong length":                      {"", "SHA-384:" + digest256, spkipin.ErrInvalidPinFormat},
		"another hash in the SHA-256 field": {"SHA-384:" + digest384, "", spkipin.ErrHashNotAllowed},
		"no pin":                            {"", "", spkipin.ErrNoPinConfigured},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := put(tc.sha256, tc.stated)
			var invalid InvalidPinError
			require.ErrorAs(t, err, &invalid)
			require.ErrorIs(t, err, tc.want)
		})
	}
	_, err = put(digest256, "SHA-384:"+digest384)
	var invalid InvalidPinError
	require.ErrorAs(t, err, &invalid)
}

func TestSPKIBootstrapper_StatedHash(t *testing.T) {
	server, _, _ := startPinHashServer(t)
	for _, hash := range spkipin.Hashes() {
		cfg := &SPKIConfig{ServerURL: server.URL, SPKIPin: serverPinUnder(t, server, hash),
			AllowedHashes: []spkipin.Hash{hash}, Logger: newTestLogger()}
		b, err := NewSPKIBootstrapper(cfg)
		require.NoError(t, err)
		_, err = b.FetchCABundle(t.Context(), nil)
		require.NoError(t, err)
		require.NoError(t, b.Close())
	}
	_, err := NewSPKIBootstrapper(&SPKIConfig{ServerURL: server.URL,
		SPKIPin: serverPinUnder(t, server, spkipin.SHA384), AllowedHashes: []spkipin.Hash{spkipin.SHA512}})
	require.ErrorIs(t, err, spkipin.ErrHashNotAllowed)
}
