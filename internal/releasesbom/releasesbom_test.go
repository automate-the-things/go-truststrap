// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package releasesbom

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	binaryName = "truststrap-linux-amd64"
	imageSBOM  = "truststrap-image-linux-amd64" + Suffix
	project    = "github.com/jeremyhahn/go-truststrap"
	release    = "v1.2.3"
	// linked is a module the test binary links.
	linked = "golang.org/x/time"
)

type object = map[string]any

func mit() []any { return []any{object{"license": object{"id": "MIT"}}} }

// comp is a component as cyclonedx-gomod writes it: the licence is evidence.
func comp(name, version string) object {
	return object{
		"type": "library", "name": name, "version": version,
		"purl":     "pkg:golang/" + name + "@" + version,
		"evidence": object{"licenses": mit()},
	}
}

func document(subject object, components ...any) object {
	return object{
		"bomFormat": "CycloneDX", "specVersion": "1.6",
		"metadata":   object{"component": subject},
		"components": components,
	}
}

func write(t *testing.T, dir, name string, content any) {
	t.Helper()
	data, ok := content.([]byte)
	if !ok {
		var err error
		if data, err = json.Marshal(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dist is a complete release directory: one binary this test builds, the SBOMs
// of the module, the binary and the image, and the checksum file. It returns
// the version of linked the binary was built with.
func dist(t *testing.T) (Config, string) {
	t.Helper()
	src := t.TempDir()
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		write(t, src, name, data)
	}
	write(t, src, "main.go", []byte("package main\n\nimport \""+linked+"/rate\"\n\nfunc main() { println(rate.Inf) }\n"))
	dir := t.TempDir()
	bin := filepath.Join(dir, binaryName)
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the artifact: %v\n%s", err, out)
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	var version string
	for _, d := range info.Deps {
		if d.Path == linked {
			version = d.Version
		}
	}
	if version == "" {
		t.Fatalf("the test binary does not record %s: %v", linked, info)
	}

	write(t, dir, binaryName+Suffix, document(
		object{"type": "application", "name": project, "version": release}, comp(linked, version)))
	write(t, dir, ModuleSBOM, document(comp(project, release), comp(linked, version)))
	write(t, dir, imageSBOM, image(version))
	write(t, dir, checksums, []byte("0  "+binaryName+"\n"))
	write(t, dir, licenceText, []byte("a licence\n"))
	return Config{DistDir: dir, ImageSBOMs: []string{imageSBOM}}, version
}

// image is an image SBOM as trivy writes it: OS packages with their licences,
// the binary by its path, and its modules without licences.
func image(version string, extra ...any) object {
	bare := func(name, version string) object {
		c := comp(name, version)
		delete(c, "evidence")
		return c
	}
	return document(object{"type": "container", "name": "registry.example/truststrap"}, append([]any{
		object{"type": "operating-system", "name": "debian", "version": "12.15"},
		object{"type": "library", "name": "tzdata", "version": "1", "purl": "pkg:deb/debian/tzdata@1", "licenses": mit()},
		object{"type": "application", "name": "usr/local/bin/truststrap"},
		bare(project, release),
		bare(linked, version),
		bare("stdlib", "v1.27.5"),
	}, extra...)...)
}

// refused runs Check and returns the one error of type T it must report.
func refused[T error](t *testing.T, cfg Config) T {
	t.Helper()
	err := Check(cfg)
	var want T
	if !errors.As(err, &want) {
		t.Fatalf("Check = %v, want a %T", err, want)
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok && len(joined.Unwrap()) != 1 {
		t.Fatalf("Check reports more than the one defect: %v", err)
	}
	return want
}

func TestCheckAcceptsACompleteDist(t *testing.T) {
	cfg, _ := dist(t)
	if err := Check(cfg); err != nil {
		t.Fatal(err)
	}
	// Where no image is published, none is asked for.
	cfg.ImageSBOMs = nil
	if err := Check(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRefusesAnArtifactWithNoSBOM(t *testing.T) {
	cfg, _ := dist(t)
	const extra = "truststrap-sdk-1.2.3.jar"
	write(t, cfg.DistDir, extra, []byte("jar"))
	if err := refused[*MissingSBOMError](t, cfg); err.Artifact != extra || err.SBOM != extra+Suffix {
		t.Fatalf("err = %#v", err)
	}
}

func TestCheckRefusesAMissingModuleSBOM(t *testing.T) {
	cfg, _ := dist(t)
	cfg.ImageSBOMs = nil
	if err := os.Remove(filepath.Join(cfg.DistDir, ModuleSBOM)); err != nil {
		t.Fatal(err)
	}
	if err := refused[*MissingSBOMError](t, cfg); err.SBOM != ModuleSBOM {
		t.Fatalf("err = %#v", err)
	}
}

func TestCheckRefusesAMissingImageSBOM(t *testing.T) {
	cfg, _ := dist(t)
	const absent = "truststrap-image-linux-arm64" + Suffix
	cfg.ImageSBOMs = append(cfg.ImageSBOMs, absent)
	if err := refused[*MissingSBOMError](t, cfg); err.SBOM != absent {
		t.Fatalf("err = %#v", err)
	}
}

func TestCheckRefusesAnSBOMThatIsNotCycloneDXJSON(t *testing.T) {
	subject := object{"name": project, "version": release}
	without := func(key string) object {
		d := document(subject)
		delete(d, key)
		return d
	}
	for name, content := range map[string]any{
		"not JSON":       []byte("<bom/>"),
		"no bomFormat":   without("bomFormat"),
		"no specVersion": without("specVersion"),
		"no metadata":    without("metadata"),
		"no name":        document(object{"version": release}),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, ModuleSBOM, content)
			if err := refused[*InvalidSBOMError](t, Config{DistDir: dir}); err.SBOM != ModuleSBOM {
				t.Fatalf("err = %#v", err)
			}
		})
	}
}

func TestCheckRefusesAComponentWithNoVersion(t *testing.T) {
	subject := comp(project, release)
	for name, tc := range map[string]struct {
		doc  object
		want string
	}{
		"component":          {document(subject, comp("example.com/dep", "")), "example.com/dep"},
		"nested component":   {document(subject, object{"name": "p", "version": "1", "licenses": mit(), "components": []any{comp("example.com/in", "")}}), "example.com/in"},
		"the module itself":  {document(comp(project, "")), project},
		"component, licence": {document(subject, object{"name": "example.com/named", "licenses": []any{object{"expression": "MIT OR ISC"}}}), "example.com/named"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, ModuleSBOM, tc.doc)
			if err := refused[*ComponentError](t, Config{DistDir: dir}); err.Component != tc.want || err.Missing != "version" {
				t.Fatalf("err = %#v", err)
			}
		})
	}
}

func TestCheckRefusesAComponentWithNoLicence(t *testing.T) {
	cfg, version := dist(t)

	t.Run("image, OS package", func(t *testing.T) {
		write(t, cfg.DistDir, imageSBOM, image(version,
			object{"type": "library", "name": "netbase", "version": "6.4", "purl": "pkg:deb/debian/netbase@6.4"}))
		if err := refused[*ComponentError](t, cfg); err.SBOM != imageSBOM || err.Component != "netbase@6.4" || err.Missing != "licence" {
			t.Fatalf("err = %#v", err)
		}
	})
	t.Run("image, Go module no other SBOM licenses", func(t *testing.T) {
		write(t, cfg.DistDir, imageSBOM, image(version,
			object{"type": "library", "name": linked, "version": "v0.0.1", "purl": "pkg:golang/" + linked + "@v0.0.1"}))
		if err := refused[*ComponentError](t, cfg); err.Component != linked+"@v0.0.1" || err.Missing != "licence" {
			t.Fatalf("err = %#v", err)
		}
	})
	t.Run("module", func(t *testing.T) {
		unlicensed := comp("example.com/dep", "v1.0.0")
		unlicensed["evidence"] = object{"licenses": []any{object{"license": object{}}}}
		dir := t.TempDir()
		write(t, dir, ModuleSBOM, document(comp(project, release), unlicensed))
		if err := refused[*ComponentError](t, Config{DistDir: dir}); err.Component != "example.com/dep@v1.0.0" || err.Missing != "licence" {
			t.Fatalf("err = %#v", err)
		}
	})
}

func TestCheckRefusesABinarySBOMThatOmitsAModuleOfItsBinary(t *testing.T) {
	cfg, version := dist(t)
	subject := object{"name": project, "version": release}

	write(t, cfg.DistDir, binaryName+Suffix, document(subject))
	if err := refused[*BuildMismatchError](t, cfg); err.Module != linked || err.Built != version || err.Stated != "" {
		t.Fatalf("omitted: err = %#v", err)
	}

	write(t, cfg.DistDir, binaryName+Suffix, document(subject, comp(linked, "v0.0.1")))
	if err := refused[*BuildMismatchError](t, cfg); err.Module != linked || err.Stated != "v0.0.1" {
		t.Fatalf("another version: err = %#v", err)
	}

	// Another program's SBOM, and an artifact that records no build.
	write(t, cfg.DistDir, binaryName+Suffix, document(object{"name": "example.com/other", "version": release}, comp(linked, version)))
	if err := refused[*InvalidSBOMError](t, cfg); !strings.Contains(err.Error(), "example.com/other") {
		t.Fatalf("another program: err = %v", err)
	}
	write(t, cfg.DistDir, binaryName, []byte("not a Go binary"))
	if err := refused[*BuildMismatchError](t, cfg); err.Artifact != binaryName || errors.Unwrap(err) == nil {
		t.Fatalf("no build information: err = %#v", err)
	}
}

func TestCheckRefusesAnImageSBOMOfAnotherRelease(t *testing.T) {
	cfg, version := dist(t)
	write(t, cfg.DistDir, ModuleSBOM, document(comp(project, "v1.2.4"), comp(linked, version), comp(project, release)))
	if err := refused[*InvalidSBOMError](t, cfg); err.SBOM != imageSBOM || !strings.Contains(err.Error(), project+"@v1.2.4") {
		t.Fatalf("err = %#v", err)
	}
}

func TestCheckRefusesADirectoryItCannotRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	if err := refused[*DistError](t, Config{DistDir: dir}); err.Path != dir || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %#v", err)
	}
	// An SBOM that exists and cannot be read is not reported as missing.
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ModuleSBOM), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := refused[*InvalidSBOMError](t, Config{DistDir: dir}); errors.Unwrap(err) == nil {
		t.Fatalf("err = %#v", err)
	}
}
