// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// setFlags sets flags of a command and restores them when the test ends.
func setFlags(t *testing.T, cmd *cobra.Command, values map[string]string) {
	t.Helper()
	for name, value := range values {
		flag := cmd.Flags().Lookup(name)
		require.NotNil(t, flag, name)
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			require.NoError(t, list.Replace(nil))
			t.Cleanup(func() { _ = list.Replace(nil); flag.Changed = false })
		} else {
			old, changed := flag.Value.String(), flag.Changed
			t.Cleanup(func() { _ = flag.Value.Set(old); flag.Changed = changed })
		}
		require.NoError(t, cmd.Flags().Set(name, value))
	}
}

// stdoutOf returns what run prints.
func stdoutOf(t *testing.T, run func() error) string {
	t.Helper()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	original := os.Stdout
	os.Stdout = write
	runErr := run()
	os.Stdout = original
	require.NoError(t, write.Close())
	out, err := io.ReadAll(read)
	require.NoError(t, err)
	require.NoError(t, runErr)
	return string(out)
}

// filePinUnder returns the pin of a certificate file under hash.
func filePinUnder(t *testing.T, path string, hash spkipin.Hash) string {
	t.Helper()
	cert, err := loadCertFromPEMFile(path)
	require.NoError(t, err)
	pin, err := spkipin.ComputePin(cert, hash)
	require.NoError(t, err)
	return pin.String()
}

func TestPinHashesFlag(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want []spkipin.Hash
		err  error
	}{
		"not given":        {nil, []spkipin.Hash{}, nil},
		"one":              {[]string{"--pin-hashes=SHA-384"}, []spkipin.Hash{spkipin.SHA384}, nil},
		"list with spaces": {[]string{"--pin-hashes=SHA-384, SHA-512"}, []spkipin.Hash{spkipin.SHA384, spkipin.SHA512}, nil},
		"unknown":          {[]string{"--pin-hashes=SHA-384,MD5"}, nil, spkipin.ErrUnknownHash},
		"empty":            {[]string{"--pin-hashes="}, nil, ErrInvalidInput},
		"empty names":      {[]string{"--pin-hashes=,"}, nil, spkipin.ErrUnknownHash},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{}
			addPinHashesFlag(cmd)
			require.NoError(t, cmd.ParseFlags(tc.args))
			got, err := pinHashesFlag(cmd)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrInvalidInput)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPinHashFlags_Exist(t *testing.T) {
	for _, cmd := range []*cobra.Command{fetchCmd, spkiFetchCmd, serveCmd} {
		assert.NotNil(t, cmd.Flags().Lookup(flagPinHashes), cmd.CommandPath())
	}
	assert.NotNil(t, spkiShowCmd.Flags().Lookup(flagHash))
}

func TestSPKIShow_EachHash(t *testing.T) {
	certFile := createTestCertFile(t)
	for _, hash := range spkipin.Hashes() {
		setFlags(t, spkiShowCmd, map[string]string{"cert-file": certFile, flagHash: string(hash)})
		out := stdoutOf(t, func() error { return runSPKIShow(spkiShowCmd, nil) })
		assert.Contains(t, out, "SPKI "+string(hash)+": "+filePinUnder(t, certFile, hash)+"\n")
	}
	setFlags(t, spkiShowCmd, map[string]string{"cert-file": certFile, flagHash: "sha384"})
	err := runSPKIShow(spkiShowCmd, nil)
	require.ErrorIs(t, err, ErrInvalidInput)
	require.ErrorIs(t, err, spkipin.ErrUnknownHash)
}

// The commands carry a pin under each hash in both directions.
func TestServeAndFetch_EachHash(t *testing.T) {
	for _, hash := range spkipin.Hashes() {
		t.Run(string(hash), func(t *testing.T) {
			serveFixture(t)
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
			_, key, err := generateIdentity(certFile, keyFile)
			require.NoError(t, err)
			key.Destroy()
			serveClientPin = filePinUnder(t, certFile, hash)
			setFlags(t, serveCmd, map[string]string{flagPinHashes: string(hash)})
			want, err := os.ReadFile(serveBundleFile)
			require.NoError(t, err)

			url, stop := startServe(t)
			pin := filePinUnder(t, serveCertFile, hash)
			setFlags(t, spkiFetchCmd, map[string]string{"server-url": url, "pin": pin,
				flagPinHashes: string(hash), flagClientCert: certFile, flagClientKey: keyFile})
			assert.Equal(t, string(want), stdoutOf(t, func() error { return runSPKIFetch(spkiFetchCmd, nil) }))
			require.NoError(t, stop())
		})
	}
}

func TestSPKIFetch_HashOutsideTheList(t *testing.T) {
	setFlags(t, spkiFetchCmd, map[string]string{"server-url": "https://127.0.0.1:1",
		"pin": strings.Repeat("ab", 32), flagPinHashes: "SHA-384"})
	err := runSPKIFetch(spkiFetchCmd, nil)
	var refused *spkipin.HashNotAllowedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, spkipin.SHA256, refused.Hash)

	setFlags(t, spkiFetchCmd, map[string]string{flagPinHashes: "MD5"})
	require.ErrorIs(t, runSPKIFetch(spkiFetchCmd, nil), spkipin.ErrUnknownHash)
}

// A refused pin ends the command. The direct method does not run in its place.
func TestFetch_RefusedPinDoesNotFallBack(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		connections.Add(1)
		_, _ = w.Write([]byte("bundle"))
	}))
	defer server.Close()

	for name, tc := range map[string]struct {
		pin, hashes string
		want        error
	}{
		"outside the list": {strings.Repeat("ab", 32), "SHA-384", spkipin.ErrHashNotAllowed},
		"unknown hash":     {"MD5:abcd", "SHA-384", spkipin.ErrUnknownHash},
		"unknown in list":  {strings.Repeat("ab", 32), "MD5", spkipin.ErrUnknownHash},
	} {
		t.Run(name, func(t *testing.T) {
			setFlags(t, fetchCmd, map[string]string{"server-url": server.URL, "spki-pin": tc.pin,
				flagPinHashes: tc.hashes, "method-order": "spki,direct"})
			err := runFetch(fetchCmd, nil)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.ErrorIs(t, err, tc.want)
		})
	}
	assert.Zero(t, connections.Load())
}

func TestRunServe_ClientPinHashOutsideTheList(t *testing.T) {
	serveFixture(t)
	serveClientPin = strings.Repeat("ab", 32)
	setFlags(t, serveCmd, map[string]string{flagPinHashes: "SHA-512"})
	err := runServe(serveCmd, nil)
	require.ErrorIs(t, err, ErrServerStart)
	require.ErrorIs(t, err, spkipin.ErrHashNotAllowed)
}

func TestRunServe_UnknownHashMakesNoKey(t *testing.T) {
	dir := serveFixture(t)
	setFlags(t, serveCmd, map[string]string{flagPinHashes: "MD5"})
	require.ErrorIs(t, runServe(serveCmd, nil), spkipin.ErrUnknownHash)
	assertNoFiles(t, dir)
}
