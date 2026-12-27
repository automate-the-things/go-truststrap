// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"
)

const (
	// identityLockTimeout bounds the wait for another first start. A holder
	// binds its address and writes two small files.
	identityLockTimeout = 30 * time.Second

	// identityLockPoll is the time between two attempts to take the lock.
	identityLockPoll = 20 * time.Millisecond
)

// errLockHeld is what tryLockDir returns while another holder has the lock.
var errLockHeld = errors.New("another process holds the lock")

// lockDir takes the exclusive lock of the identities whose key is in dir, and
// waits while another process has it. The operating system releases the lock
// when its holder ends, however it ends. unlock may be called more than once.
//
// If the wait is over the error wraps ErrIdentityBusy. Any other error means
// that dir cannot be locked.
func lockDir(ctx context.Context, dir string) (unlock func(), err error) {
	const op = "lockDir"
	ctx, cancel := context.WithTimeout(ctx, identityLockTimeout)
	defer cancel()

	for {
		var lock io.Closer
		lock, err = tryLockDir(dir)
		if err == nil {
			return sync.OnceFunc(func() {
				if err := lock.Close(); err != nil {
					slog.Warn("releasing the identity lock failed", "directory", dir, "error", err)
				}
			}), nil
		}
		if !errors.Is(err, errLockHeld) {
			return nil, commandWrapDetail(op, ErrFileOperation, "locking "+dir, err)
		}
		select {
		case <-ctx.Done():
			return nil, commandWrapDetail(op, ErrIdentityBusy, dir, ctx.Err())
		case <-time.After(identityLockPoll):
		}
	}
}
