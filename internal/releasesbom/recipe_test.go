// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build sbomtool

package releasesbom

import (
	"path/filepath"
	"testing"
)

// TestTheSBOMRecipeDescribesTheBinariesItIsRunOn runs `make sbom`, the recipe
// release.yml calls, on binaries built with the release's flags, and puts the
// result through the release gate.
func TestTheSBOMRecipeDescribesTheBinariesItIsRunOn(t *testing.T) {
	dir, version := releaseCheckout(t)
	for _, target := range []struct{ os, arch, suffix string }{
		{"linux", "amd64", ""},
		{"windows", "arm64", ".exe"},
	} {
		command(t, dir, []string{"CGO_ENABLED=0", "GOOS=" + target.os, "GOARCH=" + target.arch},
			"go", "build", "-ldflags=-s -w -X main.version="+version,
			"-o", filepath.Join("dist", "truststrap-"+target.os+"-"+target.arch+target.suffix), "./cmd/truststrap")
	}
	command(t, dir, nil, "make", "sbom", "SBOM_DIST=dist")
	if err := Check(Config{DistDir: filepath.Join(dir, "dist")}); err != nil {
		t.Fatal(err)
	}
}
