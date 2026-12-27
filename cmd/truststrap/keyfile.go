// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"

	"github.com/jeremyhahn/go-enclave"
)

// keyFileMode is the permission mask for a private key file.
const keyFileMode os.FileMode = 0600

// stagedKeyPattern names the file a key is written to before it is published
// under its own name.
const stagedKeyPattern = ".truststrap-key-*"

// These are indirected so tests can inject failures.
var (
	createTempFile = os.CreateTemp
	linkFile       = os.Link
	renameFile     = renameNew
	publishFile    = publishNew
)

// lockedBuffer allocates n bytes of locked, zeroed memory from the process's
// locked-memory budget -- the one this binary installs at startup (see
// installLockedMemoryBudget). Charging key-file scratch space to the same budget
// as the key itself is what makes that budget an honest
// account of what this process locks.
//
// A refusal is a returned error, never a process-wide purge: the allocator
// admits the request against its byte budget before any locked memory is asked
// for. It arrives as a CommandError classified ErrKeyOperation and still
// carrying the enclave error, so errors.Is reaches either -- enclave's own
// ErrBudgetExhausted and ErrLockedMemoryUnavailable included. Callers must
// Destroy what they get.
func lockedBuffer(op string, n int) (enclave.ByteAccess, error) {
	allocator, err := enclave.ProcessAllocator()
	if err != nil {
		return nil, commandWrap(op, ErrKeyOperation, err)
	}

	buf, err := allocator.NewSized(n)
	if err != nil {
		return nil, commandWrap(op, ErrKeyOperation, err)
	}

	return buf, nil
}

// stageFile writes data to a new file in dir and returns its path. The data is
// on disk when it returns, so publishing the file cannot make an empty or a
// half-written one visible. A failure leaves no file behind.
func stageFile(dir, pattern string, data []byte, mode os.FileMode) (path string, err error) {
	f, err := createTempFile(dir, pattern)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			// The first error is the reason. The file may be closed already.
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()

	if err := f.Chmod(mode); err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return f.Name(), nil
}

// publishNew gives the staged file the name path. It fails with an error that
// wraps os.ErrExist if path exists: it never replaces a file. The staged name
// may or may not remain.
//
// Each way is one step of the filesystem: path is absent or has all of the
// staged file, also when the process is killed. Where the filesystem has no such
// step, publishNew fails and makes nothing.
func publishNew(staged, path string) error {
	linkErr := linkFile(staged, path)
	if linkErr == nil || errors.Is(linkErr, os.ErrExist) {
		return linkErr
	}
	// Not every filesystem has hard links.
	renameErr := renameFile(staged, path)
	if renameErr == nil || errors.Is(renameErr, os.ErrExist) {
		return renameErr
	}
	return commandWrapDetail("publishNew", ErrFileOperation,
		path+" cannot be created in one step; make the file with another tool, or use another filesystem",
		errors.Join(linkErr, renameErr))
}
