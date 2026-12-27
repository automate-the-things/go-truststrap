// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build aix || (solaris && !illumos)

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockFileName names the file that stands for the lock of its directory. These
// platforms lock only a file that is open for writing.
const lockFileName = ".truststrap-identity.lock"

// fileLock is a locked file. Close removes the file before it releases the lock.
type fileLock struct{ *os.File }

func (l fileLock) Close() error {
	return errors.Join(os.Remove(l.Name()), l.File.Close())
}

// tryLockDir locks the lock file in dir, and makes it if it is not there.
func tryLockDir(dir string) (io.Closer, error) {
	path := filepath.Join(dir, lockFileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, keyFileMode) //#nosec G304 -- the operator names the directory
	if err != nil {
		return nil, err
	}
	err = unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart})
	if err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EINTR) {
			return nil, errLockHeld
		}
		return nil, &os.PathError{Op: "fcntl", Path: path, Err: err}
	}
	// The last holder may have removed the file after it was opened here. A lock
	// on a file without a name excludes nobody.
	locked, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	named, err := os.Lstat(path)
	if err == nil && os.SameFile(locked, named) {
		return fileLock{f}, nil
	}
	_ = f.Close()
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil, errLockHeld
	}
	return nil, err
}
