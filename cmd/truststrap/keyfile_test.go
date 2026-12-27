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

var (
	errTempCreate = errors.New("injected temp file failure")
	errNoLinks    = errors.New("injected: no hard links on this filesystem")
)

// replaceHook sets a function variable for the duration of the test.
func replaceHook[F any](t *testing.T, hook *F, replacement F) {
	t.Helper()
	original := *hook
	*hook = replacement
	t.Cleanup(func() { *hook = original })
}

func TestStageFile(t *testing.T) {
	dir := t.TempDir()
	path, err := stageFile(dir, stagedKeyPattern, []byte("key"), keyFileMode)
	require.NoError(t, err)

	assert.Equal(t, dir, filepath.Dir(path))
	assertContent(t, path, "key")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, keyFileMode, info.Mode().Perm())
}

func TestStageFile_FailureLeavesNoFile(t *testing.T) {
	for name, tc := range map[string]struct {
		create func(dir, pattern string) (*os.File, error)
		want   error
	}{
		"the file cannot be created": {
			func(string, string) (*os.File, error) { return nil, errTempCreate }, errTempCreate},
		"the file cannot be written": {
			func(dir, pattern string) (*os.File, error) {
				f, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return f, f.Close()
			}, os.ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			replaceHook(t, &createTempFile, tc.create)
			_, err := stageFile(dir, stagedKeyPattern, []byte("key"), keyFileMode)
			require.ErrorIs(t, err, tc.want)
			assertNoFiles(t, dir)
		})
	}
}

// A published file never replaces another, with or without hard links.
func TestPublishNew(t *testing.T) {
	for name, link := range map[string]func(string, string) error{
		"hard links":    os.Link,
		"no hard links": func(string, string) error { return errNoLinks },
	} {
		t.Run(name, func(t *testing.T) {
			replaceHook(t, &linkFile, link)
			dir := t.TempDir()
			staged, err := stageFile(dir, stagedKeyPattern, []byte("new"), keyFileMode)
			require.NoError(t, err)

			taken := filepath.Join(dir, "taken")
			require.NoError(t, os.WriteFile(taken, []byte("old"), keyFileMode))
			require.ErrorIs(t, publishNew(staged, taken), os.ErrExist)
			assertContent(t, taken, "old")

			free := filepath.Join(dir, "free")
			require.NoError(t, publishNew(staged, free))
			assertContent(t, free, "new")
		})
	}
}

func TestPublishNew_FailureLeavesNoName(t *testing.T) {
	replaceHook(t, &linkFile, func(string, string) error { return errNoLinks })
	dir := t.TempDir()
	require.ErrorIs(t, publishNew(filepath.Join(dir, "absent"), filepath.Join(dir, "a.key")), os.ErrNotExist)
	assertNoFiles(t, dir)
}

// A filesystem that has neither step gets an error and no file.
func TestPublishNew_NoAtomicStep(t *testing.T) {
	errNoRename := errors.New("injected: no exclusive rename on this filesystem")
	replaceHook(t, &linkFile, func(string, string) error { return errNoLinks })
	replaceHook(t, &renameFile, func(string, string) error { return errNoRename })
	dir := t.TempDir()
	staged, err := stageFile(dir, stagedKeyPattern, []byte("new"), keyFileMode)
	require.NoError(t, err)

	path := filepath.Join(dir, "a.key")
	err = publishNew(staged, path)
	require.ErrorIs(t, err, ErrFileOperation)
	require.ErrorIs(t, err, errNoLinks)
	require.ErrorIs(t, err, errNoRename)
	assert.NoFileExists(t, path)
	assertContent(t, staged, "new")
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
}
