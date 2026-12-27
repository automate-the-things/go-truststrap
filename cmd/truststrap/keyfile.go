// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-enclave"
)

// keyFileMode is the permission mask for a private key file.
const keyFileMode os.FileMode = 0600

// tempKeyPattern names the temporary file a key is written to before it is
// renamed over the destination.
const tempKeyPattern = ".truststrap-key-*"

// createTempFile is indirected so tests can inject write-path failures and
// prove an existing key file survives them.
var createTempFile = os.CreateTemp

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

// writeKeyFileAtomically writes encoded to path through a temporary file in the
// destination directory, renamed into place.
//
// Truncating the destination up front would destroy the server's existing
// identity the moment anything downstream failed -- a short write, a full disk,
// or a crash -- with no way to recover it. Any failure before the rename leaves
// the old key file untouched, and the rename itself is atomic within a
// filesystem.
//
// The caller runs it inside the borrow that keeps the encoded key in locked
// memory.
func writeKeyFileAtomically(path string, encoded []byte) error {
	dir := filepath.Dir(path)

	tmp, err := createTempFile(dir, tempKeyPattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		// Both are no-ops once the write path has succeeded.
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	// os.CreateTemp already creates the file 0600; set it explicitly so the
	// guarantee does not rest on that detail.
	if err := tmp.Chmod(keyFileMode); err != nil {
		return err
	}

	if _, err := tmp.Write(encoded); err != nil {
		return err
	}

	// Get the key material on disk before it is visible under the real name,
	// so a crash cannot leave an empty file where the identity used to be.
	if err := tmp.Sync(); err != nil {
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpName, path); err != nil {
		return err
	}

	return syncDir(dir)
}
