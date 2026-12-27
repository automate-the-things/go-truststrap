// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errStep = errors.New("injected failure of a step")

// failOn returns a function that is true on call n, counted from 1.
func failOn(n int) func() bool {
	calls := 0
	return func() bool { calls++; return calls == n }
}

// identitySteps makes one step of writing an identity fail. Together they are
// all the steps that touch the disk.
var identitySteps = map[string]func(t *testing.T){
	"staging the certificate":           func(t *testing.T) { failCreate(t, 1) },
	"staging the key":                   func(t *testing.T) { failCreate(t, 2) },
	"syncing the staged certificate":    func(t *testing.T) { failSync(t, 1) },
	"publishing the key":                func(t *testing.T) { failPublish(t, 1) },
	"syncing the published key":         func(t *testing.T) { failSync(t, 2) },
	"publishing the certificate":        func(t *testing.T) { failPublish(t, 2) },
	"syncing the published certificate": func(t *testing.T) { failSync(t, 3) },
}

func failCreate(t *testing.T, n int) {
	fail := failOn(n)
	replaceHook(t, &createTempFile, func(dir, pattern string) (*os.File, error) {
		if fail() {
			return nil, errStep
		}
		return os.CreateTemp(dir, pattern)
	})
}

func failPublish(t *testing.T, n int) {
	fail := failOn(n)
	replaceHook(t, &publishFile, func(staged, path string) error {
		if fail() {
			return errStep
		}
		return publishNew(staged, path)
	})
}

func failSync(t *testing.T, n int) {
	fail := failOn(n)
	replaceHook(t, &openDir, func(name string) (syncCloser, error) {
		if fail() {
			return nil, errStep
		}
		return os.Open(name)
	})
}

// fileNames lists dir.
func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// start loads or makes the identity and returns the error.
func start(certFile, keyFile string) error {
	_, key, err := startIdentity(certFile, keyFile)
	if err == nil {
		key.Destroy()
	}
	return err
}

func TestFirstStart_CanBeRepeatedAfterAFailureAtAnyStep(t *testing.T) {
	for name, inject := range identitySteps {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")

			t.Run("fails", func(t *testing.T) {
				inject(t)
				err := start(certFile, keyFile)
				require.ErrorIs(t, err, errStep)
				require.ErrorIs(t, err, ErrKeyGeneration)
				assertNoFiles(t, dir)
			})
			require.NoError(t, start(certFile, keyFile))
			assert.ElementsMatch(t, []string{"a.crt", "a.key"}, fileNames(t, dir))
			require.NoError(t, start(certFile, keyFile), "the next start loads the files")
		})
	}
}

// A file that appears while the identity is made belongs to somebody else.
func TestFirstStart_KeepsAFileItDidNotMake(t *testing.T) {
	for _, name := range []string{"a.key", "a.crt"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			replaceHook(t, &publishFile, func(staged, path string) error {
				if filepath.Base(path) == name {
					require.NoError(t, os.WriteFile(path, []byte("theirs"), 0o600))
				}
				return publishNew(staged, path)
			})
			err := start(filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))
			require.ErrorIs(t, err, os.ErrExist)
			assert.Equal(t, []string{name}, fileNames(t, dir))
			assertContent(t, filepath.Join(dir, name), "theirs")
		})
	}
}

// A first start that is killed between its two files leaves the key under its
// name and the certificate staged. The next start completes it with that key.
func TestFirstStart_CompletesAnInterruptedOne(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	require.NoError(t, start(certFile, keyFile))
	pin := filePin(t, certFile)
	require.NoError(t, os.Rename(certFile, filepath.Join(dir, stagedCertPrefix(certFile)+"1")))

	// The staged certificate of another start, which has no key here.
	other := t.TempDir()
	require.NoError(t, start(filepath.Join(other, "b.crt"), filepath.Join(other, "b.key")))
	stray := stagedCertPrefix(certFile) + "0"
	require.NoError(t, os.Rename(filepath.Join(other, "b.crt"), filepath.Join(dir, stray)))

	require.NoError(t, start(certFile, keyFile))
	assert.Equal(t, pin, filePin(t, certFile))
	assert.ElementsMatch(t, []string{"a.crt", "a.key", stray}, fileNames(t, dir))
}

// envKillStep tells the process that TestFirstStart_KilledInTheFallback starts
// at which of killSteps it is killed.
const envKillStep = "TRUSTSTRAP_TEST_KILL_STEP"

// killSteps are the moments around the two publications of the fallback for a
// filesystem without hard links.
var killSteps = []struct {
	name   string
	call   int  // of renameFile: 1 is the key, 2 is the certificate
	after  bool // the rename is done
	wantID bool // the key has its name, so the next start must keep it
}{
	{"before the key", 1, false, false},
	{"after the key", 1, true, true},
	{"before the certificate", 2, false, true},
	{"after the certificate", 2, true, true},
}

// TestKilledFirstStart is the process that is killed. It writes to its working
// directory, and does nothing in a normal run.
func TestKilledFirstStart(t *testing.T) {
	value := os.Getenv(envKillStep)
	if value == "" {
		t.Skip("runs only as the child of TestFirstStart_KilledInTheFallback")
	}
	index, err := strconv.Atoi(value)
	require.NoError(t, err)
	step := killSteps[index]
	kill := func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {} // the signal ends the process here
	}
	reached := failOn(step.call)
	linkFile = func(string, string) error { return errNoLinks }
	renameFile = func(staged, path string) error {
		if !reached() {
			return renameNew(staged, path)
		}
		if step.after {
			if err := renameNew(staged, path); err != nil {
				return err
			}
		}
		kill()
		return nil
	}
	t.Fatalf("the start was not killed: %v", start("a.crt", "a.key"))
}

// A kill at any point of the fallback leaves names that are absent or whole, and
// the start can be repeated.
func TestFirstStart_KilledInTheFallback(t *testing.T) {
	for i, step := range killSteps {
		t.Run(step.name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestKilledFirstStart$") //#nosec G204 G702 -- this test binary
			child.Dir = dir
			child.Env = append(os.Environ(), envKillStep+"="+strconv.Itoa(i))
			out, err := child.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, "%s", out)
			status, ok := exit.Sys().(syscall.WaitStatus)
			require.True(t, ok)
			require.Equal(t, syscall.SIGKILL, status.Signal(), "%s", out)

			before, err := os.ReadFile(keyFile)
			if step.wantID {
				require.NoError(t, err)
				assert.NotEmpty(t, before)
			} else {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			replaceHook(t, &linkFile, func(string, string) error { return errNoLinks })
			require.NoError(t, start(certFile, keyFile))
			if step.wantID {
				assertContent(t, keyFile, string(before))
			}
			require.NoError(t, start(certFile, keyFile), "the next start loads the files")
		})
	}
}

// A key without its certificate, staged or not, is still refused and kept.
func TestStart_KeyAloneIsRefused(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	require.NoError(t, start(certFile, keyFile))
	before, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.NoError(t, os.Remove(certFile))

	require.ErrorIs(t, start(certFile, keyFile), ErrCertificateLoad)
	assert.Equal(t, []string{"a.key"}, fileNames(t, dir))
	assertContent(t, keyFile, string(before))
}

// An identity file with a block that is cut off is refused, and so is a second
// key. A comment is not.
func TestLoadIdentity_ReadsWholeFilesOnly(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	require.NoError(t, start(certFile, keyFile))
	cert, err := os.ReadFile(certFile)
	require.NoError(t, err)
	key, err := os.ReadFile(keyFile)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		cert, key string
		want      error
	}{
		"comments":              {"# mine\n" + string(cert) + "# end\n", "# mine\n" + string(key) + "# end\n", nil},
		"certificate after key": {string(cert), string(key) + string(cert), nil},
		"chain cut off":         {string(cert) + string(cert[:len(cert)/2]), string(key), ErrCertificateLoad},
		"key cut off":           {string(cert), string(key[:len(key)-3]), ErrKeyLoad},
		"text cut after key":    {string(cert), string(key) + string(cert[:len(cert)/2]), ErrKeyLoad},
		"two keys":              {string(cert), string(key) + string(key), ErrKeyLoad},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(certFile, []byte(tc.cert), 0o600))
			require.NoError(t, os.WriteFile(keyFile, []byte(tc.key), 0o600))
			_, loaded, err := loadIdentity(certFile, keyFile)
			if loaded != nil {
				loaded.Destroy()
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
}
