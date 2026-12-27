// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package spkipin

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vectorFile holds the pins that the Kotlin tests compute too.
const vectorFile = "../../testdata/spki-pins.txt"

type pinVector struct {
	key    string
	hash   Hash
	digest string
	cert   *x509.Certificate
}

func readVectors(t *testing.T) []pinVector {
	t.Helper()
	data, err := os.ReadFile(vectorFile)
	require.NoError(t, err)
	vectors := make([]pinVector, 0, 4*len(Hashes()))
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		require.Len(t, fields, 4)
		der, err := base64.StdEncoding.DecodeString(fields[3])
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		vectors = append(vectors, pinVector{fields[0], Hash(fields[1]), fields[2], cert})
	}
	return vectors
}

// pinUnder returns the pin of the peer's key under hash.
func pinUnder(t *testing.T, p testPeer, hash Hash) string {
	t.Helper()
	cert, err := x509.ParseCertificate(p.cert.Certificate[0])
	require.NoError(t, err)
	pin, err := ComputePin(cert, hash)
	require.NoError(t, err)
	return pin.String()
}

// forEachHash runs a subtest for every hash of the table.
func forEachHash(t *testing.T, run func(t *testing.T, hash Hash)) {
	t.Helper()
	for _, hash := range Hashes() {
		t.Run(string(hash), func(t *testing.T) { run(t, hash) })
	}
}

func TestVectors(t *testing.T) {
	seen := map[Hash]int{}
	for _, v := range readVectors(t) {
		t.Run(v.key+"/"+string(v.hash), func(t *testing.T) {
			seen[v.hash]++
			pin, err := ComputePin(v.cert, v.hash)
			require.NoError(t, err)
			want := v.digest
			if v.hash != DefaultHash {
				want = string(v.hash) + ":" + v.digest
			}
			assert.Equal(t, want, pin.String())
			assert.Equal(t, v.hash, pin.Hash())
			require.NoError(t, VerifySPKIPin([]*x509.Certificate{v.cert}, string(v.hash)+":"+v.digest))
		})
	}
	for _, hash := range Hashes() {
		assert.NotZero(t, seen[hash], "no vector for %s", hash)
	}
	assert.Len(t, seen, len(Hashes()))
}

func TestParseHash(t *testing.T) {
	assert.Equal(t, []Hash{"SHA-256", "SHA-384", "SHA-512"}, Hashes())
	assert.Equal(t, SHA256, DefaultHash)
	for _, hash := range Hashes() {
		got, err := ParseHash(string(hash))
		require.NoError(t, err)
		assert.Equal(t, hash, got)
	}
	for _, name := range []string{"", "sha-384", "SHA384", "SHA-1", "SHA3-256", " SHA-256"} {
		_, err := ParseHash(name)
		var unknown *UnknownHashError
		require.ErrorAs(t, err, &unknown, "%q", name)
		require.ErrorIs(t, err, ErrUnknownHash)
		assert.Equal(t, name, unknown.Hash)
	}
}

func TestCheckHash(t *testing.T) {
	require.NoError(t, CheckHash(SHA512))
	require.NoError(t, CheckHash(SHA384, SHA512, SHA384))
	require.ErrorIs(t, CheckHash("MD5"), ErrUnknownHash)
	require.ErrorIs(t, CheckHash(SHA256, SHA256, "MD5"), ErrUnknownHash)
	require.ErrorIs(t, CheckHash(SHA256, SHA384), ErrHashNotAllowed)
}

func TestParsePin_NoHashStatedIsSHA256(t *testing.T) {
	cert, _ := generateTestCert(t)
	digest := ComputeSPKIPin(cert)
	require.Len(t, digest, 64)
	for _, text := range []string{digest, strings.ToUpper(digest), "SHA-256:" + digest} {
		pin, err := ParsePin(text)
		require.NoError(t, err)
		assert.Equal(t, SHA256, pin.Hash())
		assert.Equal(t, digest, pin.String())
		require.NoError(t, pin.Verify([]*x509.Certificate{cert}))
	}
	_, err := ParsePin(digest, SHA384)
	require.ErrorIs(t, err, ErrHashNotAllowed)
}

func TestParsePin_Refusals(t *testing.T) {
	hexOf := func(n int) string { return strings.Repeat("ab", n) }
	for name, tc := range map[string]struct {
		pin  string
		want error
	}{
		"empty":                       {"", ErrNoPinConfigured},
		"unknown hash":                {"SHA-1:" + hexOf(20), ErrUnknownHash},
		"hash in lower case":          {"sha-384:" + hexOf(48), ErrUnknownHash},
		"no name before the colon":    {":" + hexOf(32), ErrUnknownHash},
		"no digest":                   {"SHA-384:", ErrInvalidPinFormat},
		"not hex":                     {"SHA-384:" + strings.Repeat("zz", 48), ErrInvalidPinFormat},
		"two names":                   {"SHA-384:SHA-384:" + hexOf(48), ErrInvalidPinFormat},
		"SHA-384 digest without name": {hexOf(48), ErrInvalidPinFormat},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePin(tc.pin)
			require.ErrorIs(t, err, tc.want)
		})
	}
	forEachHash(t, func(t *testing.T, hash Hash) {
		cert, _ := generateTestCert(t)
		pin, err := ComputePin(cert, hash)
		require.NoError(t, err)
		_, err = ParsePin(string(hash) + ":" + strings.Repeat("ab", len(pin.digest)-1))
		var format *PinFormatError
		require.ErrorAs(t, err, &format)
		assert.Equal(t, hash, format.Hash)
		assert.Equal(t, 2*len(pin.digest), format.Expected)
		assert.Contains(t, err.Error(), string(hash))
	})
}

// The hash is refused before the digest is read, let alone compared.
func TestParsePin_HashIsCheckedBeforeTheDigest(t *testing.T) {
	_, err := ParsePin("SHA-512:not a digest", SHA256, SHA384)
	var refused *HashNotAllowedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, SHA512, refused.Hash)
	assert.Equal(t, []Hash{SHA256, SHA384}, refused.Allowed)
	assert.Contains(t, err.Error(), "SHA-512")
	assert.False(t, errors.Is(err, ErrInvalidPinFormat))

	_, err = ParsePin("SHA-1:not a digest")
	require.ErrorIs(t, err, ErrUnknownHash)
	assert.Contains(t, err.Error(), "SHA-1")
}

func TestComputePin_UnknownHash(t *testing.T) {
	cert, _ := generateTestCert(t)
	_, err := ComputePin(cert, "MD5")
	require.ErrorIs(t, err, ErrUnknownHash)
}

func TestPin_ZeroValueMatchesNothing(t *testing.T) {
	cert, _ := generateTestCert(t)
	require.ErrorIs(t, Pin{}.Verify([]*x509.Certificate{cert}), ErrNoPinConfigured)
	require.ErrorIs(t, Pin{digest: "x"}.Verify([]*x509.Certificate{cert}), ErrUnknownHash)
}

func TestEachHash_OneSided(t *testing.T) {
	forEachHash(t, func(t *testing.T, hash Hash) {
		server, other := newTestPeer(t), newTestPeer(t)
		serverCfg, err := NewServerTLSConfig(server.withExtra(other).cert)
		require.NoError(t, err)

		clientCfg, err := NewPinnedTLSConfig(pinUnder(t, server, hash))
		require.NoError(t, err)
		require.NoError(t, runHandshake(t, clientCfg, serverCfg).clientErr)

		// The other certificate is sent, but its key is not the one proved.
		clientCfg, err = NewPinnedTLSConfig(pinUnder(t, other, hash))
		require.NoError(t, err)
		var mismatch *PinMismatchError
		require.ErrorAs(t, runHandshake(t, clientCfg, serverCfg).clientErr, &mismatch)
		assert.Equal(t, pinUnder(t, other, hash), mismatch.Expected)
		assert.Equal(t, pinUnder(t, server, hash), mismatch.Actual)
	})
}

func TestEachHash_TwoSided(t *testing.T) {
	forEachHash(t, func(t *testing.T, hash Hash) {
		client, server, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)
		clientPin, serverPin, otherPin := pinUnder(t, client, hash), pinUnder(t, server, hash), pinUnder(t, other, hash)

		clientCfg, serverCfg := mutualPair(t, client.withExtra(other), server.withExtra(other), serverPin, clientPin)
		res := runHandshake(t, clientCfg, serverCfg)
		require.NoError(t, res.clientErr)
		require.NoError(t, res.serverErr)

		clientCfg, serverCfg = mutualPair(t, client.withExtra(other), server.withExtra(other), otherPin, clientPin)
		require.ErrorIs(t, runHandshake(t, clientCfg, serverCfg).clientErr, ErrSPKIPinMismatch)

		clientCfg, serverCfg = mutualPair(t, client.withExtra(other), server.withExtra(other), serverPin, otherPin)
		require.ErrorIs(t, runHandshake(t, clientCfg, serverCfg).serverErr, ErrSPKIPinMismatch)
	})
}

// The two sides of a session need not use the same hash.
func TestTwoSided_MixedHashes(t *testing.T) {
	client, server := newTestPeer(t), newTestPeer(t)
	clientCfg, serverCfg := mutualPair(t, client, server, pinUnder(t, server, SHA512), client.pin)
	res := runHandshake(t, clientCfg, serverCfg)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)
}

func TestTwoSided_HashOutsideTheList(t *testing.T) {
	own, peer := newTestPeer(t), newTestPeer(t)
	for name, build := range map[string]func(*MutualConfig) (*tls.Config, error){
		"client": NewMutualClientTLSConfig,
		"server": NewMutualServerTLSConfig,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := build(&MutualConfig{Certificate: own.cert, PeerPin: peer.pin, AllowedHashes: []Hash{SHA384}})
			var refused *HashNotAllowedError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, SHA256, refused.Hash)

			_, err = build(&MutualConfig{
				Certificate: own.cert, PeerPin: pinUnder(t, peer, SHA384), AllowedHashes: []Hash{SHA384}})
			require.NoError(t, err)
		})
	}
}

func TestClient_EachHash(t *testing.T) {
	handler := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("bundle")) }
	server := newTestPeer(t)
	serverCfg, err := NewServerTLSConfig(server.cert)
	require.NoError(t, err)
	url := startPinnedServer(t, serverCfg, handler)

	forEachHash(t, func(t *testing.T, hash Hash) {
		client, err := NewClient(&ClientConfig{
			ServerURL: url, SPKIPin: pinUnder(t, server, hash), AllowedHashes: []Hash{hash}})
		require.NoError(t, err)
		defer client.Close()
		body, err := client.FetchCABundle(t.Context(), "", "")
		require.NoError(t, err)
		assert.Equal(t, "bundle", string(body))
	})
}

func TestClient_PinRefusals(t *testing.T) {
	peer := newTestPeer(t)
	sha384 := pinUnder(t, peer, SHA384)
	own := peer.cert
	for name, tc := range map[string]struct {
		cfg  ClientConfig
		want error
	}{
		"hash outside the list":             {ClientConfig{SPKIPin: sha384, AllowedHashes: []Hash{SHA512}}, ErrHashNotAllowed},
		"two-sided, outside the list":       {ClientConfig{SPKIPin: sha384, AllowedHashes: []Hash{SHA512}, Certificate: &own}, ErrHashNotAllowed},
		"SHA-256 field outside the list":    {ClientConfig{SPKIPinSHA256: peer.pin, AllowedHashes: []Hash{SHA384}}, ErrHashNotAllowed},
		"unknown hash in the list":          {ClientConfig{SPKIPin: sha384, AllowedHashes: []Hash{SHA384, "MD5"}}, ErrUnknownHash},
		"both fields":                       {ClientConfig{SPKIPin: sha384, SPKIPinSHA256: peer.pin}, ErrAmbiguousPin},
		"another hash in the SHA-256 field": {ClientConfig{SPKIPinSHA256: sha384}, ErrHashNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.ServerURL = "https://127.0.0.1:1"
			_, err := NewClient(&tc.cfg)
			require.ErrorIs(t, err, tc.want)
		})
	}
}
