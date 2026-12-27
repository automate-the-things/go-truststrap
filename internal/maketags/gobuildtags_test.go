// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

// Package maketags tests the Makefile's GO_BUILD_TAGS handling: every target
// that builds, tests or scans Go code takes the extra tags, space or comma
// separated, and the integration targets keep their own tag.
package maketags

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot is the module root, where the Makefile lives.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod above %s", dir)
		}
		dir = parent
	}
}

// strippedEnv is the parent environment without make's own flags and without
// an inherited GO_BUILD_TAGS, so a case depends only on its own value.
func strippedEnv() []string {
	drop := map[string]bool{
		"MAKEFLAGS": true, "MFLAGS": true, "MAKELEVEL": true, "MAKEOVERRIDES": true, "GNUMAKEFLAGS": true,
		"GO_BUILD_TAGS": true,
	}
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !drop[name] {
			env = append(env, kv)
		}
	}
	return env
}

// dryRun prints the recipe `make -n <target>` would run.
func dryRun(t *testing.T, target string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatalf("make is required: %v", err)
	}
	cmd := exec.Command("make", append([]string{"-n", "--no-print-directory", target}, args...)...) //nolint:gosec // G204: the arguments are this suite's own cases
	cmd.Dir = repoRoot(t)
	cmd.Env = strippedEnv()
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("make -n %s %v: exit %d\n%s", target, args, exitErr.ExitCode(), buf.String())
		}
		t.Fatalf("running make: %v", err)
	}
	return buf.String()
}

func TestGoBuildTags(t *testing.T) {
	// want: the fragment each target's recipe must hold for the tag list
	// "a,b"; none: what it must not hold when no tag is given.
	targets := []struct {
		target string
		want   string
		none   string
		bare   string // the fragment with no extra tag
	}{
		{"build", "build -tags=a,b ./...", "-tags", "build ./..."},
		{"build-cli", "build -tags=a,b ", "-tags", "go build "},
		{"test", " -tags=a,b ./...", "-tags", "./..."},
		{"vet", "vet -tags=a,b ./...", "-tags", "vet ./..."},
		{"lint", "run --build-tags=a,b --timeout=5m", "--build-tags", "run --timeout=5m"},
		{"gosec", "_BIN -tags a,b -exclude=", " -tags ", "_BIN -exclude="},
		{"vuln", "_BIN -tags a,b ./...", " -tags ", "_BIN ./..."},
		{"integration-test", " make integration-test-host GO_BUILD_TAGS=a,b", "integration-test-host", "run --rm "},
		{"integration-test-host", " -tags=integration,a,b ", "-tags=integration,", " -tags=integration "},
		{"integration-test-bootstrap", " -tags=integration,a,b ", "-tags=integration,", " -tags=integration "},
	}
	values := []struct {
		name  string
		value string
		empty bool
	}{
		{"unset", "", true},
		{"blank", "   ", true},
		{"space separated", "a b", false},
		{"comma separated", "a,b", false},
		{"mixed and padded", " a,  b ", false},
		{"comma and space", "a, b", false},
	}
	for _, tc := range targets {
		for _, v := range values {
			t.Run(tc.target+"/"+v.name, func(t *testing.T) {
				var args []string
				if v.name != "unset" {
					args = []string{"GO_BUILD_TAGS=" + v.value}
				}
				out := dryRun(t, tc.target, args...)
				if v.empty {
					if !strings.Contains(out, tc.bare) {
						t.Errorf("no extra tag: want %q in:\n%s", tc.bare, out)
					}
					if strings.Contains(out, tc.none) && !strings.Contains(tc.bare, tc.none) {
						t.Errorf("no extra tag: %q must not appear in:\n%s", tc.none, out)
					}
					return
				}
				if !strings.Contains(out, tc.want) {
					t.Errorf("GO_BUILD_TAGS=%q: want %q in:\n%s", v.value, tc.want, out)
				}
			})
		}
	}
}

func TestGoBuildTagsCoverage(t *testing.T) {
	// coverage runs `go test` twice: once per package and once for the whole
	// module. Both must take the tags, or the two reports measure other code.
	const (
		perPackage  = "/$pkg.out -covermode=atomic ./pkg/$pkg/..."
		wholeModule = "/coverage.out -covermode=atomic ./..."
	)
	for _, tc := range []struct {
		name string
		args []string
		want string // what stands between `go test` and -count
	}{
		{"unset", nil, " test -count=1 "},
		{"blank", []string{"GO_BUILD_TAGS=   "}, " test -count=1 "},
		{"one tag", []string{"GO_BUILD_TAGS=a"}, " test -tags=a -count=1 "},
		{"space separated", []string{"GO_BUILD_TAGS=a b"}, " test -tags=a,b -count=1 "},
		{"comma separated", []string{"GO_BUILD_TAGS=a,b"}, " test -tags=a,b -count=1 "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dryRun(t, "coverage", tc.args...)
			for _, end := range []string{perPackage, wholeModule} {
				var found int
				for line := range strings.Lines(out) {
					if !strings.Contains(line, end) {
						continue
					}
					found++
					if !strings.Contains(line, tc.want) {
						t.Errorf("want %q in %q", tc.want, line)
					}
				}
				if found != 1 {
					t.Errorf("%d commands hold %q, want 1:\n%s", found, end, out)
				}
			}
		})
	}
}

func TestGoBuildTagsInheritedFromTheEnvironment(t *testing.T) {
	// GO_BUILD_TAGS ?= takes an exported value too; the suite drops it from
	// its own environment and passes it here on purpose.
	cmd := exec.Command("make", "-n", "--no-print-directory", "vet")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(strippedEnv(), "GO_BUILD_TAGS=a b")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n vet: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "vet -tags=a,b ./...") {
		t.Errorf("an exported GO_BUILD_TAGS: want %q in:\n%s", "vet -tags=a,b ./...", out)
	}
}
