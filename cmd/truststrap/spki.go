// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

const (
	// defaultSPKIFetchTimeout is the default timeout for SPKI-pinned fetch operations.
	defaultSPKIFetchTimeout = 15 * time.Second
)

// spkiCmd is the parent command for SPKI pin operations.
var spkiCmd = &cobra.Command{
	Use:   "spki",
	Short: "SPKI pin operations",
	Long: `Tools for computing SPKI (Subject Public Key Info) pins
and fetching CA bundles using SPKI-pinned TLS.

Subcommands:
  fetch - Fetch CA bundle with SPKI-pinned TLS verification
  show  - Compute and display SPKI pin from a PEM certificate file`,
}

// spkiFetchCmd fetches a CA bundle using SPKI-pinned TLS.
var spkiFetchCmd = &cobra.Command{
	Use:   cmdFetch,
	Short: "Fetch CA bundle with SPKI-pinned TLS",
	Long: `Fetch a CA certificate bundle from a server using SPKI pin verification
instead of standard CA-based TLS verification.

The SPKI pin is the hash of the server's SubjectPublicKeyInfo: a hex-encoded
SHA-256 digest, or the name of the hash, a colon and the digest, such as
SHA-384:ab12... --pin-hashes limits the hashes that are accepted.
Use 'truststrap spki show' to compute the pin from a certificate file.

With --client-cert and --client-key the session is two-sided: the client also
proves its own key, which the server checks against its --client-pin.`,
	RunE: runSPKIFetch,
}

// spkiShowCmd computes and displays the SPKI pin from a PEM certificate file.
var spkiShowCmd = &cobra.Command{
	Use:   cmdShow,
	Short: "Show SPKI pin of a PEM certificate file",
	Long: `Compute and display the hash of the SubjectPublicKeyInfo (SPKI) from a
PEM-encoded certificate file. --hash names the hash. This pin can be used for SPKI-pinned
TLS bootstrap with the 'truststrap spki fetch' command.`,
	RunE: runSPKIShow,
}

func init() {
	spkiCmd.AddCommand(spkiFetchCmd)
	spkiCmd.AddCommand(spkiShowCmd)

	// Flags for spki fetch.
	spkiFetchCmd.Flags().String("server-url", "", "server URL (e.g., https://kms.example.com:8443) (required)")
	spkiFetchCmd.Flags().String("pin", "", "SPKI pin: hex SHA-256 digest, or HASH:digest such as SHA-384:ab12... (required)")
	addPinHashesFlag(spkiFetchCmd)
	addClientIdentityFlags(spkiFetchCmd)

	// Flags for spki show.
	spkiShowCmd.Flags().String("cert-file", "", "path to PEM certificate file (required)")
	spkiShowCmd.Flags().String(flagHash, string(spkipin.DefaultHash), "hash of the pin: "+hashNames())
}

const (
	// flagHash names the hash of the pin that spki show prints.
	flagHash = "hash"

	// flagPinHashes limits the hashes a pin may be under.
	flagPinHashes = "pin-hashes"
)

// hashNames lists the hashes a pin may be made with, for help texts.
func hashNames() string {
	names := make([]string, 0, len(spkipin.Hashes()))
	for _, h := range spkipin.Hashes() {
		names = append(names, string(h))
	}
	return strings.Join(names, ", ")
}

// addPinHashesFlag adds the flag that limits the hashes a pin may be under.
func addPinHashesFlag(cmd *cobra.Command) {
	cmd.Flags().StringSlice(flagPinHashes, nil,
		"comma-separated hashes a pin may be under: "+hashNames()+" (default: all of them)")
}

// pinHashesFlag reads the flag of addPinHashesFlag. A flag that is given but
// names no hash is refused: an empty list would accept every hash.
func pinHashesFlag(cmd *cobra.Command) ([]spkipin.Hash, error) {
	names, _ := cmd.Flags().GetStringSlice(flagPinHashes)
	if len(names) == 0 && cmd.Flags().Changed(flagPinHashes) {
		return nil, fmt.Errorf("%w: --%s names no hash", ErrInvalidInput, flagPinHashes)
	}
	hashes := make([]spkipin.Hash, 0, len(names))
	for _, name := range names {
		hash, err := spkipin.ParseHash(strings.TrimSpace(name))
		if err != nil {
			return nil, fmt.Errorf("%w: --%s: %w", ErrInvalidInput, flagPinHashes, err)
		}
		hashes = append(hashes, hash)
	}
	return hashes, nil
}

// runSPKIFetch retrieves a CA bundle using SPKI-pinned TLS verification.
func runSPKIFetch(cmd *cobra.Command, args []string) error {
	serverURL, _ := cmd.Flags().GetString("server-url")
	pin, _ := cmd.Flags().GetString("pin")
	certFile, _ := cmd.Flags().GetString(flagClientCert)
	keyFile, _ := cmd.Flags().GetString(flagClientKey)

	if serverURL == "" {
		return fmt.Errorf("%w: --server-url is required", ErrInvalidInput)
	}
	if pin == "" {
		return fmt.Errorf("%w: --pin is required", ErrInvalidInput)
	}
	hashes, err := pinHashesFlag(cmd)
	if err != nil {
		return err
	}

	slog.Debug("fetching CA bundle with SPKI pin verification", "url", serverURL)

	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	ctx, cancel := context.WithTimeout(sigCtx, defaultSPKIFetchTimeout)
	defer cancel()

	bundle, err := fetchSPKI(ctx, serverURL, pin, hashes, certFile, keyFile)
	if err != nil {
		return err
	}

	slog.Info("received CA bundle", "bytes", len(bundle))
	return writeOutput(bundle)
}

// runSPKIShow computes and displays the SPKI pin from a PEM certificate file.
func runSPKIShow(cmd *cobra.Command, args []string) error {
	certFile, _ := cmd.Flags().GetString("cert-file")

	if certFile == "" {
		return fmt.Errorf("%w: --cert-file is required", ErrInvalidInput)
	}

	cert, err := loadCertFromPEMFile(certFile)
	if err != nil {
		return err
	}

	name, _ := cmd.Flags().GetString(flagHash)
	pin, err := spkipin.ComputePin(cert, spkipin.Hash(name))
	if err != nil {
		return fmt.Errorf("%w: --%s: %w", ErrInvalidInput, flagHash, err)
	}

	// The value after the label is the pin as the other commands take it.
	fmt.Printf("SPKI %s: %s\n", pin.Hash(), pin)
	fmt.Printf("Subject:      %s\n", cert.Subject.String())
	fmt.Printf("Issuer:       %s\n", cert.Issuer.String())
	return nil
}
