// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-truststrap/pkg/bootstrapserver"
)

// Sentinel errors for the serve command.
var (
	// ErrBundleFileRequired is returned when the --bundle-file flag is not provided.
	ErrBundleFileRequired = errors.New("serve: --bundle-file is required")

	// ErrBundleFileNotFound is returned when the specified bundle file does not exist.
	ErrBundleFileNotFound = errors.New("serve: bundle file not found")

	// ErrBundleFileInvalid is returned when the bundle file cannot be read or
	// holds no bundle the server can serve.
	ErrBundleFileInvalid = errors.New("serve: bundle file cannot be served")

	// ErrKeyGeneration is returned when the TLS key and its certificate cannot
	// be made or written.
	ErrKeyGeneration = errors.New("serve: key generation failed")

	// ErrKeyLoad is returned when a TLS key cannot be loaded.
	ErrKeyLoad = errors.New("key load failed")

	// ErrCertificateLoad is returned when a TLS certificate cannot be loaded or
	// is not the certificate of its key.
	ErrCertificateLoad = errors.New("certificate load failed")

	// ErrIdentityBusy is returned when another start on the same certificate and
	// key files does not finish.
	ErrIdentityBusy = errors.New("serve: another start is using the certificate and key files")

	// ErrServerStart is returned when the bootstrap server fails to start.
	ErrServerStart = errors.New("serve: server start failed")

	// ErrServerStop is returned when the bootstrap server fails to shut down.
	// It is distinct from ErrServerStart because the two say different things
	// about the TLS key: a start failure means no connection ever used it, a
	// stop failure means one may still be using it.
	ErrServerStop = errors.New("serve: server stop failed")
)

const (
	// flagListen is the name of the serve listen address flag. It is referenced
	// by name when asking whether the operator actually set it.
	flagListen = "listen"

	// flagClientPin is the name of the flag that turns on the two-sided form.
	flagClientPin = "client-pin"

	// serveStopTimeout bounds the graceful shutdown.
	serveStopTimeout = 10 * time.Second
)

// Flag variables for the serve command.
var (
	serveBundleFile     string
	serveConfigFile     string
	serveCertFile       string
	serveKeyFile        string
	serveClientPin      string
	serveListenAddr     string
	serveMaxConnections int
)

// serveStarted is called with the bound address once the server listens. Tests
// replace it to learn the address.
var serveStarted = func(net.Addr) {}

// fileBundleProvider implements truststrap.BundleProvider by reading a PEM file
// from disk on each invocation.
type fileBundleProvider struct {
	path string
}

// CABundle reads and returns the CA bundle PEM data from the configured file path.
func (p *fileBundleProvider) CABundle() ([]byte, error) {
	return os.ReadFile(p.path)
}

// serveCmd runs a TLS 1.3 bootstrap server that serves a CA bundle PEM file.
var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run the TLS 1.3 bootstrap server",
	Long: `Run a bootstrap server that serves a CA certificate bundle PEM file over
TLS 1.3 at ` + bootstrapserver.DefaultBundlePath + `.

Clients verify the server by the pin of its public key (spki), by a TLSA
record (dane) or by the system trust store (direct). The server logs its pin at
startup. If neither the certificate file nor the key file exists, the server
makes a P-256 key and a self-signed certificate and writes them there.

With --client-pin the session is two-sided: the server serves only the client
whose certificate carries the pinned key.

The server does not start when it cannot read the bundle.

The listen address is configurable through the YAML configuration file
(serve.listen), the environment (TRUSTSTRAP_SERVE_LISTEN) and the --listen
flag, in that order of increasing precedence.`,
	RunE: runServe,
}

func init() {
	serveCmd.Flags().StringVar(&serveBundleFile, "bundle-file", "",
		"path to PEM CA bundle file (required)")
	serveCmd.Flags().StringVar(&serveCertFile, "cert-file", "truststrap-tls.crt",
		"path to the PEM certificate chain of the server")
	serveCmd.Flags().StringVar(&serveKeyFile, "key-file", "truststrap-tls.key",
		"path to the PEM PKCS#8 private key of the server")
	serveCmd.Flags().StringVar(&serveClientPin, flagClientPin, "",
		"hex-encoded SHA-256 SPKI pin of the one client to serve (default: serve every client)")
	serveCmd.Flags().StringVar(&serveListenAddr, flagListen, bootstrapserver.DefaultListenAddr,
		"TCP listen address (config serve.listen, env "+envPrefix+"_SERVE_LISTEN)")
	serveCmd.Flags().IntVar(&serveMaxConnections, "max-connections", bootstrapserver.DefaultMaxConnections,
		"maximum concurrent connections")
	serveCmd.Flags().StringVar(&serveConfigFile, "config", "",
		"path to YAML configuration file (default: truststrap.yaml in ., $HOME/.truststrap, /etc/truststrap)")
}

// runServe validates inputs, resolves the configuration, loads or generates
// the TLS key, starts the bootstrap server, and waits for a termination signal.
func runServe(cmd *cobra.Command, args []string) error {
	const op = "runServe"

	if serveBundleFile == "" {
		return ErrBundleFileRequired
	}
	// An empty value is a pin that got lost, for example an unset variable, and
	// not the wish to serve every client.
	if cmd.Flags().Changed(flagClientPin) && serveClientPin == "" {
		return commandFailure(op, ErrInvalidInput, "--"+flagClientPin+" is empty; leave it out to serve every client")
	}
	sigCtx, sigStop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer sigStop()

	// The bundle comes first: a server that has nothing to serve must not make
	// a key.
	provider := &fileBundleProvider{path: serveBundleFile}
	if _, err := bootstrapserver.LoadBundle(sigCtx, provider); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return commandWrapDetail(op, ErrBundleFileNotFound, serveBundleFile, err)
		}
		return commandWrapDetail(op, ErrBundleFileInvalid, serveBundleFile, err)
	}

	// Resolve the configuration: defaults, then file, then environment, with
	// the flag layer applied on top.
	v, err := loadConfig(serveConfigFile)
	if err != nil {
		return err
	}
	listenAddr := resolveListenAddr(serveListenAddr, cmd.Flags().Changed(flagListen), v)

	id, err := prepareIdentity(sigCtx, serveCertFile, serveKeyFile)
	if err != nil {
		return err
	}
	defer id.unlock()
	// Destroying the key unmaps its locked pages, so it must not happen while
	// a connection could still be signing with it. Everything up to a graceful
	// stop is safe; the shutdown path below decides the rest.
	destroyKey := true
	defer func() {
		if destroyKey {
			id.key.Destroy()
		}
	}()

	server, err := bootstrapserver.New(&bootstrapserver.Config{
		ListenAddr:     listenAddr,
		Certificate:    id.cert,
		ClientPin:      serveClientPin,
		BundleProvider: provider,
		MaxConnections: serveMaxConnections,
		Logger:         slog.Default(),
	})
	if err != nil {
		return commandWrap(op, ErrServerStart, err)
	}
	// The files are written last: a start that fails on its configuration or on
	// its address leaves none.
	if err := server.Listen(); err != nil {
		return commandWrap(op, ErrServerStart, err)
	}
	if err := id.publish(); err != nil {
		return errors.Join(err, server.Stop(context.Background()))
	}
	if err := server.Start(); err != nil {
		return commandWrap(op, ErrServerStart, errors.Join(err, server.Stop(context.Background())))
	}
	slog.Info("listening", "addr", server.Addr().String(), "spki_pin", pinOf(id.cert), "two_sided", serveClientPin != "")
	serveStarted(server.Addr())

	<-sigCtx.Done()
	slog.Info("shutdown signal received")

	stopCtx, stopCancel := context.WithTimeout(context.Background(), serveStopTimeout)
	defer stopCancel()

	// A nil error is the only proof that no connection uses the key any more.
	// On every other outcome the locked pages stay mapped, and process exit
	// reclaims them.
	if err := server.Stop(stopCtx); err != nil {
		destroyKey = false
		if !errors.Is(err, bootstrapserver.ErrShutdownIncomplete) {
			return commandWrap(op, ErrServerStop, err)
		}
		slog.Warn("shutdown incomplete, key material released at process exit")
	}

	slog.Info("server stopped")
	return nil
}
