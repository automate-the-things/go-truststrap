// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package releasesbom is the release gate on SBOMs (#126): it refuses a release
// directory in which an artifact has no CycloneDX SBOM, or has one that does not
// describe it. `make sbom` and `make sbom-image` write the SBOMs.
// internal/cmd/release-sbom-check runs this check from the command line. It
// belongs before the checksums are computed, so that they cover the SBOMs.
package releasesbom

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	// Suffix is what an SBOM's file name adds to the name of its artifact.
	Suffix = ".cdx.json"

	// ModuleSBOM is the SBOM of the Go module itself, which a release ships as
	// a tag and not as a file.
	ModuleSBOM = "truststrap-module" + Suffix

	// checksums is the release's checksum file. It describes the artifacts and
	// is not one of them.
	checksums = "SHA256SUMS.txt"

	// licenceText is the project's licence, which a release ships beside the
	// binaries. It is a text and has no components.
	licenceText = "LICENSE"

	// goPURL is the package URL prefix of a Go module.
	goPURL = "pkg:golang/"

	// stdlibPURL is how trivy lists the Go standard library in an image. It
	// gives it a version and no licence, and no module SBOM lists it.
	stdlibPURL = goPURL + "stdlib@"
)

// Config says what a release holds.
type Config struct {
	// DistDir is the directory whose files the release publishes.
	DistDir string

	// ImageSBOMs are the file names, in DistDir, of the container image's
	// SBOMs, one for each platform. It is empty when no image is published.
	ImageSBOMs []string
}

type licence struct {
	License struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type component struct {
	Type     string    `json:"type"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	PURL     string    `json:"purl"`
	Licences []licence `json:"licenses"`
	Evidence struct {
		Licences []licence `json:"licenses"`
	} `json:"evidence"`
	Components []component `json:"components"`
}

// id is the component's name, with its version when it has one.
func (c *component) id() string {
	if c.Version == "" {
		return c.Name
	}
	return c.Name + "@" + c.Version
}

// licensed reports whether the component names a licence, asserted or found in
// its source (evidence, which is how cyclonedx-gomod reports a detected one).
func (c *component) licensed() bool {
	for _, list := range [][]licence{c.Licences, c.Evidence.Licences} {
		for _, l := range list {
			if l.License.ID != "" || l.License.Name != "" || l.Expression != "" {
				return true
			}
		}
	}
	return false
}

type bom struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component *component `json:"component"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

// checker collects every problem of one release, so that one run names them all.
type checker struct {
	dir  string
	errs []error

	// licensed holds the id of every component the module's and the binaries'
	// SBOMs give a licence for.
	licensed map[string]bool
}

// Check returns nil when every artifact of the release has an SBOM that
// describes it, and otherwise an error that joins one typed error for each
// problem: *DistError, *MissingSBOMError, *InvalidSBOMError, *ComponentError or
// *BuildMismatchError.
//
// Every component must state a version and a licence. An image SBOM differs in
// one point: trivy reads the Go modules of the image's binary without their
// licences, so those must be licensed in the module's or a binary's SBOM.
//
// The licence of the released project itself is not required: the generator
// finds it only when the version is already published.
func Check(cfg Config) error {
	entries, err := os.ReadDir(cfg.DistDir)
	if err != nil {
		return &DistError{Path: cfg.DistDir, Err: err}
	}
	c := &checker{dir: cfg.DistDir, licensed: map[string]bool{}}

	module := c.load("Go module", ModuleSBOM)
	if module != nil {
		c.components(ModuleSBOM, module)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || name == checksums || name == licenceText || strings.HasSuffix(name, Suffix) {
			continue
		}
		c.binary(name)
	}
	for _, name := range cfg.ImageSBOMs {
		c.image(name, module)
	}
	return errors.Join(c.errs...)
}

func (c *checker) fail(err error) { c.errs = append(c.errs, err) }

// load reads one SBOM. It records the problem and returns nil when the SBOM is
// absent, is not CycloneDX JSON, or does not name what it describes.
func (c *checker) load(artifact, name string) *bom {
	data, err := os.ReadFile(filepath.Join(c.dir, name)) // #nosec G304 -- a file of the release directory
	if errors.Is(err, fs.ErrNotExist) {
		c.fail(&MissingSBOMError{Artifact: artifact, SBOM: name})
		return nil
	}
	if err != nil {
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "cannot be read", Err: err})
		return nil
	}
	var b bom
	if err := json.Unmarshal(data, &b); err != nil {
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "is not JSON", Err: err})
		return nil
	}
	switch {
	case b.BOMFormat != "CycloneDX":
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "bomFormat is not CycloneDX"})
	case b.SpecVersion == "":
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "states no specVersion"})
	case b.Metadata.Component == nil || b.Metadata.Component.Name == "":
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "does not name what it describes (metadata.component)"})
	default:
		return &b
	}
	return nil
}

// components checks the SBOM of the module or of a binary: the released version
// it describes, and every component's version and licence.
func (c *checker) components(name string, b *bom) {
	subject := b.Metadata.Component
	if subject.Version == "" {
		c.fail(&ComponentError{SBOM: name, Component: subject.id(), Missing: "version"})
	}
	if subject.licensed() {
		c.licensed[subject.id()] = true
	}
	for _, comp := range flatten(b.Components) {
		c.version(name, comp)
		if comp.licensed() {
			c.licensed[comp.id()] = true
		} else {
			c.fail(&ComponentError{SBOM: name, Component: comp.id(), Missing: "licence"})
		}
	}
}

func (c *checker) version(name string, comp *component) {
	if comp.Version == "" {
		c.fail(&ComponentError{SBOM: name, Component: comp.id(), Missing: "version"})
	}
}

// binary checks one artifact of the release directory: its SBOM's components,
// and that they are the modules the linker recorded in the binary.
func (c *checker) binary(name string) {
	b := c.load(name, name+Suffix)
	if b == nil {
		return
	}
	c.components(name+Suffix, b)

	info, err := buildinfo.ReadFile(filepath.Join(c.dir, name))
	if err != nil {
		c.fail(&BuildMismatchError{Artifact: name, Err: err})
		return
	}
	if b.Metadata.Component.Name != info.Main.Path {
		c.fail(&InvalidSBOMError{
			SBOM:    name + Suffix,
			Problem: "describes " + b.Metadata.Component.Name + ", and the binary is built from " + info.Main.Path,
		})
	}
	stated := map[string]string{}
	for _, comp := range flatten(b.Components) {
		stated[comp.Name] = comp.Version
	}
	for _, dep := range info.Deps {
		if dep.Replace != nil {
			dep = dep.Replace
		}
		if stated[dep.Path] != dep.Version {
			c.fail(&BuildMismatchError{Artifact: name, Module: dep.Path, Built: dep.Version, Stated: stated[dep.Path]})
		}
	}
}

// image checks the SBOM of the container image for one platform. module is the
// Go module's SBOM, or nil when that one was refused.
func (c *checker) image(name string, module *bom) {
	b := c.load("container image", name)
	if b == nil {
		return
	}
	released := ""
	if module != nil {
		released = module.Metadata.Component.id()
	}
	found := false
	for _, comp := range flatten(b.Components) {
		found = found || comp.id() == released
		// The binary itself, listed by its path as the parent of its modules.
		if comp.Type == "application" && comp.PURL == "" {
			continue
		}
		c.version(name, comp)
		switch {
		case comp.Type == "operating-system", strings.HasPrefix(comp.PURL, stdlibPURL), comp.licensed():
		case strings.HasPrefix(comp.PURL, goPURL) && c.licensed[comp.id()]:
		default:
			c.fail(&ComponentError{SBOM: name, Component: comp.id(), Missing: "licence"})
		}
	}
	if module != nil && !found {
		c.fail(&InvalidSBOMError{SBOM: name, Problem: "does not list " + released + ", the module this release is of"})
	}
}

// flatten lists the components and those nested in them.
func flatten(list []component) []*component {
	var out []*component
	for i := range list {
		out = append(out, &list[i])
		out = append(out, flatten(list[i].Components)...)
	}
	return out
}
