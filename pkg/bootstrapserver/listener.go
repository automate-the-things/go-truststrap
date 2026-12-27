// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"log/slog"
	"net"
)

// limitListener applies the server's two limits to a TCP listener. A connection
// over a limit is closed before a TLS byte is read from it.
type limitListener struct {
	net.Listener
	limiter *rateLimiter
	// slots holds one element per open connection.
	slots  chan struct{}
	logger *slog.Logger
	// stopping is closed by shutdown, before the listener is.
	stopping chan struct{}
}

// Accept returns the next connection within both limits. The caller gives its
// slot back with release.
func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.admit(conn) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// admit takes a slot for conn, or logs which limit refused it.
func (l *limitListener) admit(conn net.Conn) bool {
	remote := conn.RemoteAddr().String()
	ip, _, err := net.SplitHostPort(remote)
	if err != nil {
		l.logger.Error("unreadable remote address", "remote", remote, "error", err)
		return false
	}
	if !l.limiter.Allow(ip) {
		l.logger.Warn("rate limit reached, connection closed", "remote", remote)
		return false
	}
	select {
	case l.slots <- struct{}{}:
		return true
	default:
		l.logger.Warn("connection limit reached, connection closed", "remote", remote)
		return false
	}
}

// shutdown stops accepting. It is called once.
func (l *limitListener) shutdown() {
	close(l.stopping)
	l.limiter.Stop()
	_ = l.Close()
}

// release gives one connection's slot back.
func (l *limitListener) release() {
	<-l.slots
}
