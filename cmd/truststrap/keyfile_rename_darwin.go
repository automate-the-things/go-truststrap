// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameNew renames staged to path in one step and fails if path exists.
func renameNew(staged, path string) error {
	if err := unix.RenamexNp(staged, path, unix.RENAME_EXCL); err != nil {
		return &os.LinkError{Op: "renamex_np", Old: staged, New: path, Err: err}
	}
	return nil
}
