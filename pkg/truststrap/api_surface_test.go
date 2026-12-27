// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststrap_test

// This file has no build tag and is in an external test package. It compiles
// in the default build and in the "fips" build, so it fails the build when
// either one drops or changes a declaration that an importer uses.

import (
	"context"
	"crypto/tls"
	"net"
	"testing"

	"github.com/jeremyhahn/go-truststrap/pkg/bootstrapserver"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

// pkg/spkipin: the pin, both pinned forms and the session exporter.
var (
	_ func(string, ...tls.CurveID) (*tls.Config, error)          = spkipin.NewPinnedTLSConfig
	_ func(*spkipin.MutualConfig) (*spkipin.MutualDialer, error) = spkipin.NewMutualDialer
	_ func(*spkipin.MutualConfig) (*tls.Config, error)           = spkipin.NewMutualServerTLSConfig
	_ func(tls.Certificate, ...tls.CurveID) (*tls.Config, error) = spkipin.NewServerTLSConfig
	_ error                                                      = (*spkipin.PinMismatchError)(nil)
	_ error                                                      = (*spkipin.ServerError)(nil)
	_ error                                                      = spkipin.ErrSPKIPinMismatch
	_ error                                                      = spkipin.ErrResponseTooLarge
	_ error                                                      = spkipin.ErrClientCertificateNotRequested

	_ func(*spkipin.MutualDialer, context.Context, net.Conn) (*tls.Conn, error)      = (*spkipin.MutualDialer).Handshake
	_ func(*spkipin.MutualDialer, context.Context, string, string) (net.Conn, error) = (*spkipin.MutualDialer).DialContext
)

// pkg/bootstrapserver: the TLS 1.3 server.
var (
	_ func(*bootstrapserver.Config) (*bootstrapserver.Server, error) = bootstrapserver.New
	_ func(*bootstrapserver.Server) error                            = (*bootstrapserver.Server).Start
	_ func(*bootstrapserver.Server, context.Context) error           = (*bootstrapserver.Server).Stop
	_ func(*bootstrapserver.Server) net.Addr                         = (*bootstrapserver.Server).Addr

	// A caller keeps or releases its key on this error.
	_ error = bootstrapserver.ErrShutdownIncomplete
)

// pkg/truststrap: the methods behind the Bootstrapper interface.
var (
	_ truststrap.Bootstrapper = (*truststrap.DANEBootstrapper)(nil)
	_ truststrap.Bootstrapper = (*truststrap.SPKIBootstrapper)(nil)
	_ truststrap.Bootstrapper = (*truststrap.DirectBootstrapper)(nil)
	_ truststrap.Bootstrapper = (*truststrap.TOFUBootstrapper)(nil)
	_ truststrap.Bootstrapper = (*truststrap.EmbeddedBootstrapper)(nil)
	_ truststrap.Bootstrapper = (*truststrap.AutoBootstrapper)(nil)
)

// TestAPISurface makes this file a test target. The compiler enforces the
// assertions above.
func TestAPISurface(t *testing.T) {
	if len(truststrap.DefaultMethodOrder) == 0 {
		t.Error("DefaultMethodOrder is empty")
	}
}
