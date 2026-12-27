// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-truststrap/internal/releasesbom"
)

const module = `{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"name":"example.com/m","version":"v1.0.0","licenses":[{"license":{"id":"MIT"}}]}}}`

const image = `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":{"name":"image"}},
"components":[{"type":"library","name":"example.com/m","version":"v1.0.0","purl":"pkg:golang/example.com/m@v1.0.0"}]}`

func dist(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRunPassesOnACompleteDist(t *testing.T) {
	dir := dist(t, map[string]string{releasesbom.ModuleSBOM: module, "a.cdx.json": image, "b.cdx.json": image})
	var log bytes.Buffer
	if err := run([]string{"-dist", dir, "-image-sbom", "a.cdx.json", "-image-sbom", "b.cdx.json"}, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), dir) {
		t.Fatalf("log = %q", log.String())
	}
}

func TestRunFailsAndNamesTheArtifact(t *testing.T) {
	dir := dist(t, map[string]string{releasesbom.ModuleSBOM: module, "a.cdx.json": image, "truststrap-linux-amd64": "x"})
	err := run([]string{"-dist", dir, "-image-sbom", "a.cdx.json", "-image-sbom", "b.cdx.json"}, &bytes.Buffer{})
	var missing *releasesbom.MissingSBOMError
	if !errors.As(err, &missing) || missing.Artifact != "truststrap-linux-amd64" {
		t.Fatalf("err = %v, want a MissingSBOMError for the binary", err)
	}
	// Every -image-sbom counts, and one run names every problem.
	if !strings.Contains(err.Error(), "b.cdx.json") {
		t.Fatalf("err = %v, want it to name b.cdx.json", err)
	}
}

func TestRunRefusesArgumentsItDoesNotTake(t *testing.T) {
	dir := dist(t, map[string]string{releasesbom.ModuleSBOM: module})
	var arg *ArgumentError
	if err := run([]string{"-dist", dir, "stray", "-image-sbom", "b.cdx.json"}, &bytes.Buffer{}); !errors.As(err, &arg) || arg.Argument != "stray" {
		t.Fatalf("err = %v, want an ArgumentError", err)
	}
	if err := run([]string{"-h"}, &bytes.Buffer{}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err = %v, want ErrHelp", err)
	}
}
