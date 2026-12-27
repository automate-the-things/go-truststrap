// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build sbomimage

package releasesbom

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestTheImageSBOMRecipeDescribesTheBuiltImage builds the root Dockerfile as
// release.yml does, runs `make sbom-image` on the image, and puts the result
// through the release gate beside the module's SBOM.
func TestTheImageSBOMRecipeDescribesTheBuiltImage(t *testing.T) {
	const image = "go-truststrap:sbom-test"
	dir, version := releaseCheckout(t)

	// The build container cannot reach the first-party module without the
	// job's credential. It goes in as an optional BuildKit secret, from a file
	// outside the build context (Dockerfile, Makefile integration-test).
	secret := filepath.Join(t.TempDir(), "gomodauth")
	if err := os.WriteFile(secret, []byte(os.Getenv("GIT_CONFIG_KEY_0")), 0o600); err != nil {
		t.Fatal(err)
	}
	command(t, dir, []string{"DOCKER_BUILDKIT=1"}, "docker", "build",
		"--secret", "id=gomodauth,src="+secret, "--build-arg", "VERSION=v"+version, "-t", image, ".")

	command(t, dir, nil, "make", "sbom", "SBOM_DIST=dist")
	command(t, dir, nil, "make", "sbom-image", "SBOM_DIST=dist", "IMAGE="+image, "SBOM_PLATFORM=linux/"+runtime.GOARCH)
	if err := Check(Config{
		DistDir:    filepath.Join(dir, "dist"),
		ImageSBOMs: []string{"truststrap-image-linux-" + runtime.GOARCH + Suffix},
	}); err != nil {
		t.Fatal(err)
	}
}
