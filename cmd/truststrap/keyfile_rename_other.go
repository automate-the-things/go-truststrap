// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !windows

package main

import (
	"errors"
	"os"
)

// renameNew would rename staged to path and fail if path exists. This platform
// has no call that does both in one step.
func renameNew(staged, path string) error {
	return &os.LinkError{Op: "rename", Old: staged, New: path, Err: errors.ErrUnsupported}
}
