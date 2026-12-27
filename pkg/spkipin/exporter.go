// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"crypto/tls"
	"fmt"
)

const (
	// exporterLabel is the exporter label RFC 9266 registers for tls-exporter.
	exporterLabel = "EXPORTER-Channel-Binding"

	// ExporterSize is the length in bytes of the value Exporter returns.
	ExporterSize = 32
)

// Exporter returns the tls-exporter channel binding of a session (RFC 9266).
// The value is the same on both ends of one session and differs between
// sessions, so a caller can bind application data to the session it is sent on.
//
// It returns an error wrapping ErrExporterUnavailable for a connection whose
// handshake is not complete or that is not TLS 1.3.
func Exporter(state tls.ConnectionState) ([]byte, error) {
	if !state.HandshakeComplete {
		return nil, fmt.Errorf("%w: the handshake is not complete", ErrExporterUnavailable)
	}
	if state.Version != tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: the session is %s", ErrExporterUnavailable, tls.VersionName(state.Version))
	}
	// RFC 9266 section 3 gives a zero-length context.
	value, err := state.ExportKeyingMaterial(exporterLabel, nil, ExporterSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrExporterUnavailable, err)
	}
	return value, nil
}
