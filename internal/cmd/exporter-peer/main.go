// SPDX-License-Identifier: Apache-2.0

// Command exporter-peer is the Go end of the Kotlin SDK's exporter test. It is
// a two-sided pinned TLS server that sends each client the RFC 9266 value it
// computed for that connection, so the client can compare it with its own.
//
// It prints its address on standard output and stops when standard input
// closes. It is a test tool and is in no release.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

// connectionTimeout bounds one connection, handshake included.
const connectionTimeout = 20 * time.Second

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "exporter-peer:", err)
		os.Exit(1)
	}
}

// run serves until stdin closes.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("exporter-peer", flag.ContinueOnError)
	flags.SetOutput(stderr)
	certFile := flags.String("cert-file", "", "PEM certificate of this server")
	keyFile := flags.String("key-file", "", "PEM private key of this server")
	clientPin := flags.String("client-pin", "", "SPKI pin of the client")
	if err := flags.Parse(args); err != nil {
		return err
	}

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	config, err := spkipin.NewMutualServerTLSConfig(&spkipin.MutualConfig{Certificate: cert, PeerPin: *clientPin})
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	go func() {
		// Any end of standard input means that the test is over.
		_, _ = io.Copy(io.Discard, stdin)
		_ = listener.Close()
	}()

	if _, err := fmt.Fprintln(stdout, listener.Addr()); err != nil {
		_ = listener.Close()
		return err
	}
	for {
		raw, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := answer(tls.Server(raw, config)); err != nil {
			// The client sees a closed connection; the reason is here.
			_, _ = fmt.Fprintln(stderr, "exporter-peer:", err)
		}
	}
}

// answer completes the handshake, sends the exporter value and closes conn.
func answer(conn *tls.Conn) (err error) {
	defer func() { err = errors.Join(err, conn.Close()) }()

	if err := conn.SetDeadline(time.Now().Add(connectionTimeout)); err != nil {
		return err
	}
	if err := conn.HandshakeContext(context.Background()); err != nil {
		return err
	}
	value, err := spkipin.Exporter(conn.ConnectionState())
	if err != nil {
		return err
	}
	_, err = conn.Write(value)
	return err
}
