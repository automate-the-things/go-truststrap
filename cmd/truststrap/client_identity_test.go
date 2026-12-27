// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

// countConnections listens on a loopback port, closes every connection and
// returns the https URL and the number of connections so far.
func countConnections(t *testing.T) (url string, connections *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	connections = new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	return "https://" + listener.Addr().String(), connections
}

// parseFlags runs args through the parser of cmd, as from a shell, and puts
// every flag back to its default when the test ends.
func parseFlags(t *testing.T, cmd *cobra.Command, args ...string) {
	t.Helper()
	reset := func() {
		cmd.Flags().Visit(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	reset()
	t.Cleanup(reset)
	require.NoError(t, cmd.ParseFlags(args))
}

// Only flags that are left out mean the one-sided form. Both fetch commands
// refuse an empty or incomplete pair before any method connects.
func TestFetch_IncompleteClientIdentityIsRefused(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for command, tc := range map[string]struct {
		cmd     *cobra.Command
		pinFlag string
	}{
		"fetch":      {fetchCmd, "--spki-pin"},
		"spki fetch": {spkiFetchCmd, "--pin"},
	} {
		for name, args := range map[string][]string{
			"both empty":                 {"--client-cert=", "--client-key="},
			"both empty, next arguments": {"--client-cert", "", "--client-key", ""},
			"only an empty certificate":  {"--client-cert="},
			"only an empty key":          {"--client-key="},
			"only a certificate":         {"--client-cert=a.crt"},
			"only a key":                 {"--client-key=a.key"},
			"the certificate is empty":   {"--client-cert=", "--client-key=a.key"},
			"the key is empty":           {"--client-cert=a.crt", "--client-key="},
		} {
			t.Run(command+"/"+name, func(t *testing.T) {
				url, connections := countConnections(t)
				parseFlags(t, tc.cmd, append([]string{"--server-url", url, tc.pinFlag, pin}, args...)...)

				err := tc.cmd.RunE(tc.cmd, nil)
				require.ErrorIs(t, err, ErrInvalidInput)
				require.ErrorContains(t, err, "--client-cert")
				require.Zero(t, connections.Load(), "a method connected")
			})
		}
	}
}

// An identity that no configured method would use is refused, not ignored.
func TestFetch_UnusedClientIdentityIsRefused(t *testing.T) {
	for name, args := range map[string][]string{
		"no pin":                    nil,
		"no spki in --method-order": {"--spki-pin", strings.Repeat("ab", 32), "--method-order", "direct"},
	} {
		t.Run(name, func(t *testing.T) {
			url, connections := countConnections(t)
			parseFlags(t, fetchCmd, append([]string{"--server-url", url, "--client-cert=a.crt", "--client-key=a.key"}, args...)...)

			err := runFetch(fetchCmd, nil)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.ErrorContains(t, err, "need the spki method")
			require.Zero(t, connections.Load(), "a method connected")
		})
	}
}
