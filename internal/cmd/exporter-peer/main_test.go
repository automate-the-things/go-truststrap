// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// newIdentity makes a self-signed certificate and returns it with its pin.
func newIdentity(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, spkipin.ComputeSPKIPin(leaf)
}

// writeIdentity writes cert and its key as PEM files.
func writeIdentity(t *testing.T, cert tls.Certificate) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "peer.crt"), filepath.Join(dir, "peer.key")
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	for path, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: der},
	} {
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
	}
	return certFile, keyFile
}

func TestRun_SendsTheExporterOfTheConnection(t *testing.T) {
	server, serverPin := newIdentity(t)
	client, clientPin := newIdentity(t)
	certFile, keyFile := writeIdentity(t, server)

	stdin, stop := io.Pipe()
	output, stdout := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"-cert-file", certFile, "-key-file", keyFile, "-client-pin", clientPin}, stdin, stdout, io.Discard)
	}()
	addr, err := bufio.NewReader(output).ReadString('\n')
	require.NoError(t, err)

	dial := func(cert tls.Certificate) (sent, own []byte) {
		dialer, err := spkipin.NewMutualDialer(&spkipin.MutualConfig{Certificate: cert, PeerPin: serverPin})
		require.NoError(t, err)
		conn, err := dialer.DialContext(t.Context(), "tcp", strings.TrimSpace(addr))
		require.NoError(t, err)
		defer conn.Close()
		own, err = spkipin.Exporter(conn.(*tls.Conn).ConnectionState())
		require.NoError(t, err)
		// A refused client reads an error here, and no value.
		sent, _ = io.ReadAll(conn)
		return sent, own
	}

	first, own := dial(client)
	assert.Equal(t, own, first)
	refused, _ := dial(server)
	assert.Empty(t, refused, "a client with another key gets no value")
	second, own := dial(client)
	assert.Equal(t, own, second)
	assert.NotEqual(t, first, second)

	require.NoError(t, stop.Close())
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop when standard input closed")
	}
}

func TestRun_InvalidArguments(t *testing.T) {
	cert, pin := newIdentity(t)
	certFile, keyFile := writeIdentity(t, cert)
	for name, args := range map[string][]string{
		"unknown flag": {"-nope"},
		"no identity":  {"-client-pin", pin},
		"no pin":       {"-cert-file", certFile, "-key-file", keyFile},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, run(args, strings.NewReader(""), io.Discard, io.Discard))
		})
	}
}
