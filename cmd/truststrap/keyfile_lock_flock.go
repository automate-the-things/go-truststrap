// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !aix && (!solaris || illumos)

package main

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// tryLockDir locks the directory itself, so the lock leaves no file behind and
// needs no write access.
func tryLockDir(dir string) (io.Closer, error) {
	d, err := os.Open(dir) //#nosec G304 -- the operator names the directory
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) //#nosec G115 -- a file descriptor fits an int
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		return d, nil
	}
	_ = d.Close()
	if errors.Is(err, unix.EWOULDBLOCK) {
		return nil, errLockHeld
	}
	return nil, &os.PathError{Op: "flock", Path: dir, Err: err}
}
