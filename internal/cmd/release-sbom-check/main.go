// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Command release-sbom-check fails when a release directory holds an artifact
// without an SBOM that describes it. The release workflow runs it before it
// computes the checksums:
//
//	go run ./internal/cmd/release-sbom-check -dist dist \
//	    -image-sbom truststrap-image-linux-amd64.cdx.json
//
// See package internal/releasesbom for what it checks.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jeremyhahn/go-truststrap/internal/releasesbom"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ArgumentError is an argument the command does not take.
type ArgumentError struct {
	// Argument is the first unexpected argument.
	Argument string
}

func (e *ArgumentError) Error() string {
	return "release-sbom-check: unexpected argument " + e.Argument
}

func run(args []string, log io.Writer) error {
	var cfg releasesbom.Config
	flags := flag.NewFlagSet("release-sbom-check", flag.ContinueOnError)
	flags.SetOutput(log)
	flags.StringVar(&cfg.DistDir, "dist", "dist", "directory whose files the release publishes")
	flags.Func("image-sbom", "file name in -dist of a container image SBOM the release must have (repeatable)", func(name string) error {
		cfg.ImageSBOMs = append(cfg.ImageSBOMs, name)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	// A flag after a stray argument is not parsed, and the check it asks for
	// would silently not run.
	if flags.NArg() > 0 {
		return &ArgumentError{Argument: flags.Arg(0)}
	}
	if err := releasesbom.Check(cfg); err != nil {
		return err
	}
	fmt.Fprintf(log, "every artifact in %s has an SBOM that describes it\n", cfg.DistDir)
	return nil
}
