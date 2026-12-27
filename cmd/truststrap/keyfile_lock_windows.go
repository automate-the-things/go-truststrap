// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// lockFileName names the file that stands for the lock of its directory.
	lockFileName = ".truststrap-identity.lock"

	// Opening a file that is being deleted is refused like a file without
	// access. The first passes at once, the second stays.
	deletePendingAttempts = 10
	deletePendingWait     = 10 * time.Millisecond
)

// handleCloser closes a file handle.
type handleCloser windows.Handle

func (h handleCloser) Close() error { return windows.CloseHandle(windows.Handle(h)) }

// tryLockDir opens the lock file in dir and shares it with nobody. Windows
// removes the file when the handle is closed, also when the process is killed.
func tryLockDir(dir string) (io.Closer, error) {
	path := filepath.Join(dir, lockFileName)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	for range deletePendingAttempts {
		var h windows.Handle
		h, err = windows.CreateFile(name, windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.OPEN_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			return handleCloser(h), nil
		}
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, errLockHeld
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			break
		}
		time.Sleep(deletePendingWait)
	}
	return nil, &os.PathError{Op: "CreateFile", Path: path, Err: err}
}
