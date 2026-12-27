// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

// syncDir does nothing on Windows. Flushing to disk goes through
// FlushFileBuffers, which requires a handle with write access, and os.Open
// opens a directory for reading only. os.Rename calls MoveFileEx without
// MOVEFILE_WRITE_THROUGH, so a nil error here does not mean that the rename is
// on disk: a crash soon after it can still undo it.
func syncDir(string) error { return nil }
