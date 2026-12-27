// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package fipsgate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	// fakeGoLogEnv, when set, turns this test binary into the stand-in for the
	// go command: it appends its FIPS settings and arguments to the named file.
	fakeGoLogEnv = "TRUSTSTRAP_FIPSGATE_FAKE_GO_LOG"
	// fakeGoFailEnv names the one logged line the stand-in exits non-zero on.
	fakeGoFailEnv = "TRUSTSTRAP_FIPSGATE_FAKE_GO_FAIL"
	// fakeGoPathEnv holds the path of the stand-in. $(GO) is shell text in the
	// recipe, so make is given a quoted reference to this variable, not the path.
	fakeGoPathEnv = "TRUSTSTRAP_FIPSGATE_FAKE_GO_PATH"

	repoRoot = "../.."
)

func TestMain(m *testing.M) {
	if log := os.Getenv(fakeGoLogEnv); log != "" {
		os.Exit(fakeGo(log, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeGo(log string, args []string) int {
	line := fmt.Sprintf("GOFIPS140=%s GODEBUG=%s go %s",
		os.Getenv("GOFIPS140"), os.Getenv("GODEBUG"), strings.Join(args, " "))
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is this suite's own temp file
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	_, writeErr := fmt.Fprintln(f, line)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if line == os.Getenv(fakeGoFailEnv) {
		return 1
	}
	return 0
}

// testBinary returns the path of this test binary, which is the stand-in.
func testBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("locating the test binary: %v", err)
	}
	return self
}

// runTestFIPS runs `make test-fips <args>` with the stand-in at goPath as
// $(GO). It returns the go commands the target ran, its output and its error.
func runTestFIPS(t *testing.T, goPath, failOn string, args ...string) ([]string, string, error) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "go.log")
	cmd := exec.Command("make", append([]string{"test-fips", `GO="$$` + fakeGoPathEnv + `"`}, args...)...) //nolint:gosec // G204: the arguments are this suite's own cases
	cmd.Dir = repoRoot
	// Only PATH is passed on: `make test` puts its own MAKEFLAGS in the
	// environment, and `make test-fips` its own GOFIPS140 and GODEBUG.
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		fakeGoLogEnv + "=" + log,
		fakeGoFailEnv + "=" + failOn,
		fakeGoPathEnv + "=" + goPath,
	}
	out, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(log) //nolint:gosec // G304: the path is this suite's own temp file
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reading the stand-in's log: %v", err)
	}
	var calls []string
	if text := strings.TrimSpace(string(data)); text != "" {
		calls = strings.Split(text, "\n")
	}
	return calls, string(out), runErr
}

// passes returns the go commands test-fips must run for the given modules.
func passes(modules ...string) []string {
	want := make([]string, 0, 2*len(modules))
	for _, module := range modules {
		prefix := "GOFIPS140=" + module + " GODEBUG=fips140=only go "
		want = append(want,
			prefix+"build -tags fips ./...",
			prefix+"test -tags fips -count=1 -timeout=900s ./...")
	}
	return want
}

// TestTestFIPS_RunsBothModulesWhateverIsOverridden: a FIPS_MODULES given on the
// make command line must not drop a pass, and an empty one must not drop both.
func TestTestFIPS_RunsBothModulesWhateverIsOverridden(t *testing.T) {
	want := passes("v1.26.0", "latest")
	cases := []struct {
		name string
		args []string
	}{
		{name: "no override"},
		{name: "empty override", args: []string{"FIPS_MODULES="}},
		{name: "latest only", args: []string{"FIPS_MODULES=latest"}},
		{name: "GOFIPS140 override", args: []string{"GOFIPS140=off"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, out, err := runTestFIPS(t, testBinary(t), "", tc.args...)
			if err != nil {
				t.Fatalf("make test-fips: %v\n%s", err, out)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("make test-fips ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestTestFIPS_RunsAGoCommandWhosePathHasShellCharacters: the harness works
// wherever the test binary is built, including below a directory whose name has
// a space, a quote or another character the shell acts on.
func TestTestFIPS_RunsAGoCommandWhosePathHasShellCharacters(t *testing.T) {
	want := passes("v1.26.0", "latest")
	for _, name := range []string{"with space", `it's $HOME; "x" & y`} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("creating the directory: %v", err)
			}
			goPath := filepath.Join(dir, "go")
			if err := os.Symlink(testBinary(t), goPath); err != nil {
				t.Fatalf("linking the stand-in: %v", err)
			}
			got, out, err := runTestFIPS(t, goPath, "")
			if err != nil {
				t.Fatalf("make test-fips: %v\n%s", err, out)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("make test-fips ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestTestFIPS_FailsWhenAnyPassFails: the target stops at the first build or
// test that fails, and does not report success.
func TestTestFIPS_FailsWhenAnyPassFails(t *testing.T) {
	all := passes("v1.26.0", "latest")
	for i, failing := range all {
		t.Run(failing, func(t *testing.T) {
			got, out, err := runTestFIPS(t, testBinary(t), failing)
			if want := all[:i+1]; !slices.Equal(got, want) {
				t.Fatalf("make test-fips ran:\n%s\nwant:\n%s\noutput:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"), out)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("make test-fips: got error %v, want a non-zero exit\n%s", err, out)
			}
			if strings.Contains(out, "FIPS tests passed") {
				t.Fatalf("make test-fips reported success after a failure:\n%s", out)
			}
		})
	}
}

// TestTestFIPS_MatchesTheNightlyMatrix: the local target and the nightly FIPS
// job test the same modules.
func TestTestFIPS_MatchesTheNightlyMatrix(t *testing.T) {
	path := filepath.Join(repoRoot, ".github", "workflows", "nightly.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the nightly workflow: %v", err)
	}
	matrix := regexp.MustCompile(`(?m)^ +gofips140: \[([^\]]+)\]$`).FindAllStringSubmatch(string(data), -1)
	if len(matrix) != 1 {
		t.Fatalf("%s has %d gofips140 matrix lines, want 1", path, len(matrix))
	}
	modules := strings.Split(matrix[0][1], ",")
	for i := range modules {
		modules[i] = strings.TrimSpace(modules[i])
	}
	got, out, err := runTestFIPS(t, testBinary(t), "")
	if err != nil {
		t.Fatalf("make test-fips: %v\n%s", err, out)
	}
	if want := passes(modules...); !slices.Equal(got, want) {
		t.Fatalf("make test-fips ran:\n%s\nthe nightly matrix wants:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
