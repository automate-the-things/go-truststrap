// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTempCreate = errors.New("injected temp file failure")

func TestWriteKeyFileAtomically_ReplacesAndTightens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.key")
	require.NoError(t, os.WriteFile(path, []byte("a longer old content"), 0o600))
	require.NoError(t, os.Chmod(path, 0o644)) //#nosec G302 -- the loose mode is the subject

	require.NoError(t, writeKeyFileAtomically(path, []byte("new")))

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, keyFileMode, info.Mode().Perm())
	assertOneFile(t, dir)
}

// A server's key cannot be recovered if a failed rewrite leaves its file empty
// or half-written, so the write goes through a rename.
func TestWriteKeyFileAtomically_FailurePreservesTheOldKey(t *testing.T) {
	original := createTempFile
	t.Cleanup(func() { createTempFile = original })

	for name, tc := range map[string]struct {
		create func(dir, pattern string) (*os.File, error)
		want   error
	}{
		"temp file cannot be created": {
			func(string, string) (*os.File, error) { return nil, errTempCreate }, errTempCreate},
		"write to temp file fails": {
			func(dir, pattern string) (*os.File, error) {
				f, err := original(dir, pattern)
				if err != nil {
					return nil, err
				}
				return f, f.Close()
			}, os.ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "a.key")
			require.NoError(t, os.WriteFile(path, []byte("old"), keyFileMode))
			createTempFile = tc.create

			require.ErrorIs(t, writeKeyFileAtomically(path, []byte("new")), tc.want)

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "old", string(got))
			assertOneFile(t, dir)
		})
	}
}

func assertOneFile(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file may be left behind")
}
