// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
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
	_, key, err := loadOrGenerateIdentity(certFile, keyFile)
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
