// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/bootstrapserver"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// badListenAddr can never be bound, on any host.
const badListenAddr = "999.999.999.999:99999"

// serveFixture points the serve globals at a valid bundle and at certificate
// and key files that do not exist yet, restores them when the test ends, and
// returns the directory of the two.
func serveFixture(t *testing.T) string {
	t.Helper()

	bundle, certFile, keyFile, config := serveBundleFile, serveCertFile, serveKeyFile, serveConfigFile
	pin, maxConnections, ctx := serveClientPin, serveMaxConnections, serveCmd.Context()
	t.Cleanup(func() {
		serveBundleFile, serveCertFile, serveKeyFile, serveConfigFile = bundle, certFile, keyFile, config
		serveClientPin, serveMaxConnections = pin, maxConnections
		serveCmd.SetContext(ctx)
	})

	dir := t.TempDir()
	identity, key, err := startIdentity(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	require.NoError(t, err)
	key.Destroy()
	require.NotEmpty(t, identity.Certificate)

	out := t.TempDir()
	serveBundleFile = filepath.Join(dir, "ca.crt")
	serveCertFile = filepath.Join(out, "tls.crt")
	serveKeyFile = filepath.Join(out, "tls.key")
	serveMaxConnections = 10
	serveCmd.SetContext(t.Context())
	return out
}

// startIdentity loads or makes the identity and gives it its files, as serve
// does. The caller must Destroy the key.
func startIdentity(certFile, keyFile string) (tls.Certificate, *tlsKey, error) {
	id, err := prepareIdentity(context.Background(), certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := id.publish(); err != nil {
		id.key.Destroy()
		return tls.Certificate{}, nil, err
	}
	return id.cert, id.key, nil
}

// startServe runs the command on a free port and returns the server's URL and
// a function that ends the command and gives its error.
func startServe(t *testing.T) (url string, stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	serveCmd.SetContext(ctx)
	setListenFlag(t, "127.0.0.1:0")

	started := make(chan net.Addr, 1)
	original := serveStarted
	serveStarted = func(addr net.Addr) { started <- addr }
	t.Cleanup(func() { serveStarted = original })

	done := make(chan error, 1)
	go func() { done <- runServe(serveCmd, nil) }()
	select {
	case addr := <-started:
		return "https://" + addr.String(), func() error { cancel(); return <-done }
	case err := <-done:
		t.Fatalf("serve ended early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start")
	}
	return "", nil
}

// filePin returns the pin of the first certificate in a PEM file.
func filePin(t *testing.T, path string) string {
	t.Helper()
	chain, err := readCertificateFile(path)
	require.NoError(t, err)
	return spkipin.ComputeSPKIPin(chain[0])
}

func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "no key and no certificate may be written")
}

func TestRunServe_ServesAndKeepsItsPin(t *testing.T) {
	serveFixture(t)
	want, err := os.ReadFile(serveBundleFile)
	require.NoError(t, err)

	url, stop := startServe(t)
	pin := filePin(t, serveCertFile)
	got, err := fetchSPKI(t.Context(), url, pin, "", "")
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
	require.NoError(t, stop())

	// The second run loads what the first one wrote.
	url, stop = startServe(t)
	_, err = fetchSPKI(t.Context(), url, pin, "", "")
	require.NoError(t, err)
	require.NoError(t, stop())
}

func TestRunServe_TwoSided(t *testing.T) {
	serveFixture(t)
	dir := t.TempDir()
	paths := make([]string, 0, 4)
	for _, name := range []string{"client", "other"} {
		certFile, keyFile := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		_, key, err := startIdentity(certFile, keyFile)
		require.NoError(t, err)
		key.Destroy()
		paths = append(paths, certFile, keyFile)
	}
	serveClientPin = filePin(t, paths[0])

	url, stop := startServe(t)
	pin := filePin(t, serveCertFile)
	_, err := fetchSPKI(t.Context(), url, pin, paths[0], paths[1])
	require.NoError(t, err)
	_, err = fetchSPKI(t.Context(), url, pin, paths[2], paths[3])
	require.ErrorIs(t, err, ErrFetchFailed)
	_, err = fetchSPKI(t.Context(), url, pin, "", "")
	require.ErrorIs(t, err, ErrFetchFailed)
	require.NoError(t, stop())
}

func TestRunServe_StopsOnSignal(t *testing.T) {
	serveFixture(t)
	setListenFlag(t, "127.0.0.1:0")
	original := serveStarted
	t.Cleanup(func() { serveStarted = original })
	serveStarted = func(net.Addr) { _ = syscall.Kill(syscall.Getpid(), syscall.SIGINT) }
	require.NoError(t, runServe(serveCmd, nil))
}

// A server with nothing to serve stops before it makes a key.
func TestRunServe_UnusableBundleMakesNoKey(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, []byte("data"), 0o600))
	empty := filepath.Join(t.TempDir(), "empty.pem")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	good, err := os.ReadFile(createTestCertFile(t))
	require.NoError(t, err)
	broken := filepath.Join(t.TempDir(), "broken.pem")
	require.NoError(t, os.WriteFile(broken, append(good, good[:len(good)/2]...), 0o600)) //#nosec G703 -- a path in the test's own directory

	for name, tc := range map[string]struct {
		path string
		want error
	}{
		"not named":       {"", ErrBundleFileRequired},
		"absent":          {"/nonexistent/bundle.pem", ErrBundleFileNotFound},
		"a directory":     {t.TempDir(), ErrBundleFileInvalid},
		"unreadable path": {filepath.Join(notADir, "x"), ErrBundleFileInvalid},
		"no certificates": {notADir, ErrBundleFileInvalid},
		"empty":           {empty, ErrBundleFileInvalid},
		"a broken block":  {broken, ErrBundleFileInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			dir := serveFixture(t)
			serveBundleFile = tc.path
			require.ErrorIs(t, runServe(serveCmd, nil), tc.want)
			assertNoFiles(t, dir)
		})
	}
}

// occupiedAddr returns an address that another listener holds.
func occupiedAddr(t *testing.T) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String()
}

// A first start that fails before it serves leaves no file, whatever stopped it.
func TestRunServe_StartErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(t *testing.T)
		want error
	}{
		"flag address": {func(t *testing.T) { setListenFlag(t, badListenAddr) }, ErrServerStart},
		// The environment and the file have to reach the listener itself, not
		// just the resolver.
		"environment address": {func(t *testing.T) {
			t.Setenv(envServeListen, badListenAddr)
			require.False(t, serveCmd.Flags().Changed(flagListen))
		}, ErrServerStart},
		"config file address": {func(t *testing.T) {
			unsetEnv(t, envServeListen)
			serveConfigFile = writeConfig(t, badListenAddr)
			require.False(t, serveCmd.Flags().Changed(flagListen))
		}, ErrServerStart},
		"occupied port": {func(t *testing.T) { setListenFlag(t, occupiedAddr(t)) }, bootstrapserver.ErrListen},
		"too many connections": {func(*testing.T) {
			serveMaxConnections = bootstrapserver.MaxMaxConnections + 1
		}, bootstrapserver.ErrInvalidConfig},
		"client pin": {func(*testing.T) { serveClientPin = "not a pin" }, bootstrapserver.ErrInvalidConfig},
	} {
		t.Run(name, func(t *testing.T) {
			dir := serveFixture(t)
			tc.set(t)
			err := runServe(serveCmd, nil)
			require.ErrorIs(t, err, ErrServerStart)
			require.ErrorIs(t, err, tc.want)
			assertNoFiles(t, dir)
		})
	}
}

// A start that fails does not complete an interrupted one either.
func TestRunServe_StartErrorKeepsAnInterruptedStart(t *testing.T) {
	dir := serveFixture(t)
	_, key, err := startIdentity(serveCertFile, serveKeyFile)
	require.NoError(t, err)
	key.Destroy()
	staged := stagedCertPrefix(serveCertFile) + "1"
	require.NoError(t, os.Rename(serveCertFile, filepath.Join(dir, staged)))

	setListenFlag(t, occupiedAddr(t))
	require.ErrorIs(t, runServe(serveCmd, nil), bootstrapserver.ErrListen)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, staged, entries[0].Name())
	assert.Equal(t, filepath.Base(serveKeyFile), entries[1].Name())
}

// Files that cannot be written end the start, and the port is free again.
func TestRunServe_PublishErrorFreesThePort(t *testing.T) {
	dir := serveFixture(t)
	free, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := free.Addr().String()
	require.NoError(t, free.Close())

	setListenFlag(t, addr)
	serveCertFile = filepath.Join(dir, "missing", "tls.crt")
	require.ErrorIs(t, runServe(serveCmd, nil), ErrKeyGeneration)
	assertNoFiles(t, dir)
	again, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)
	require.NoError(t, again.Close())
}

// Only a flag that is left out means the one-sided form. The command runs
// through its parser, as from a shell.
func TestServe_EmptyClientPinIsRefused(t *testing.T) {
	for name, args := range map[string][]string{
		"with an equals sign":  {"--client-pin="},
		"as the next argument": {"--client-pin", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := serveFixture(t)
			setListenFlag(t, "127.0.0.1:0")
			t.Cleanup(func() { serveCmd.Flags().Lookup(flagClientPin).Changed = false })
			original := serveStarted
			t.Cleanup(func() { serveStarted = original })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			serveCmd.SetContext(ctx)
			listened := false
			serveStarted = func(net.Addr) { listened = true; cancel() }

			require.NoError(t, serveCmd.ParseFlags(args))
			err := runServe(serveCmd, nil)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.ErrorContains(t, err, "--client-pin")
			assert.False(t, listened)
			assertNoFiles(t, dir)
		})
	}
}

func TestRunServe_MissingConfigFileMakesNoKey(t *testing.T) {
	dir := serveFixture(t)
	serveConfigFile = filepath.Join(t.TempDir(), "absent.yaml")
	require.ErrorIs(t, runServe(serveCmd, nil), ErrConfigRead)
	assertNoFiles(t, dir)
}

func TestRunServe_KeyLoadError(t *testing.T) {
	serveFixture(t)
	require.NoError(t, os.WriteFile(serveKeyFile, []byte("not a key"), 0o600))
	require.ErrorIs(t, runServe(serveCmd, nil), ErrCertificateLoad)
}

func TestServeCmd_HasExpectedFlags(t *testing.T) {
	for _, name := range []string{"bundle-file", "cert-file", "key-file", "client-pin", "listen", "max-connections", "config"} {
		assert.NotNil(t, serveCmd.Flags().Lookup(name), name)
	}
}

func TestGenerateIdentity(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	cert, key, err := startIdentity(certFile, keyFile)
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	assert.Equal(t, key.Public(), cert.Leaf.PublicKey)

	info, err := os.Stat(keyFile)
	require.NoError(t, err)
	assert.Equal(t, keyFileMode, info.Mode().Perm(), "a private key file must be owner-only")

	// The files are the usual PEM forms, so other tools read them.
	_, err = tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
}

func TestGenerateIdentity_WriteErrors(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing", "file")

	_, _, err := startIdentity(filepath.Join(dir, "a.crt"), missing)
	require.ErrorIs(t, err, ErrKeyGeneration)
	requireCommandError(t, err, "generateIdentity")

	_, _, err = startIdentity(missing, filepath.Join(dir, "a.key"))
	require.ErrorIs(t, err, ErrKeyGeneration)
	assertNoFiles(t, dir)
}

func TestLoadIdentity_Errors(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	identityFiles := func(name string) (string, string) {
		certFile, keyFile := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		_, key, err := startIdentity(certFile, keyFile)
		require.NoError(t, err)
		key.Destroy()
		return certFile, keyFile
	}
	block := func(kind, body string) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte(body)})
	}
	certFile, keyFile := identityFiles("a")
	_, otherKey := identityFiles("b")
	absent := filepath.Join(dir, "absent")

	for name, tc := range map[string]struct {
		cert, key string
		want      error
	}{
		"certificate absent":    {absent, keyFile, ErrCertificateLoad},
		"key absent":            {certFile, absent, ErrKeyLoad},
		"another key":           {certFile, otherKey, ErrCertificateLoad},
		"no certificate in PEM": {keyFile, keyFile, ErrInvalidInput},
		"broken certificate":    {file("c", block(pemTypeCertificate, "x")), keyFile, ErrInvalidInput},
		"key is not PEM":        {certFile, file("d", []byte("x")), ErrKeyFileMalformed},
		"key file is empty":     {certFile, file("e", nil), ErrKeyFileMalformed},
		"key is not PKCS#8":     {certFile, file("f", block("EC PRIVATE KEY", "x")), ErrKeyFileMalformed},
		"broken key":            {certFile, file("g", block(pemTypePrivateKey, "x")), ErrKeyFileMalformed},
		"key file too large":    {certFile, file("h", make([]byte, maxTLSKeyFileSize)), ErrKeyFileMalformed},
		"key is a directory":    {certFile, dir, ErrKeyLoad},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := startIdentity(tc.cert, tc.key)
			require.ErrorIs(t, err, tc.want)
			requireCommandError(t, err, "loadIdentity")
		})
	}
}

func TestTLSKey_DestroyedKeyDoesNotSign(t *testing.T) {
	dir := t.TempDir()
	_, key, err := startIdentity(filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))
	require.NoError(t, err)
	key.Destroy()
	_, err = x509.CreateCertificateRequest(nil, &x509.CertificateRequest{}, key)
	require.ErrorIs(t, err, ErrKeyOperation)
	empty := t.TempDir()
	_, err = stageTLSKey(empty, key)
	require.Error(t, err)
	assertNoFiles(t, empty)
}

func TestLoadClientIdentity(t *testing.T) {
	cert, key, err := loadClientIdentity("", "")
	require.NoError(t, err)
	assert.Nil(t, cert)
	assert.Nil(t, key)

	_, _, err = loadClientIdentity("a", "")
	require.ErrorIs(t, err, ErrInvalidInput)

	// A client never makes an identity: the server could not know its pin.
	dir := t.TempDir()
	_, _, err = loadClientIdentity(filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))
	require.ErrorIs(t, err, ErrCertificateLoad)
	assertNoFiles(t, dir)
}
