// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package bootstrapserver

import (
	"errors"
	"strings"
)

var (
	// ErrInvalidConfig is returned by New and NewHandler for a configuration
	// they cannot use.
	ErrInvalidConfig = errors.New("bootstrapserver: invalid configuration")

	// ErrListen is returned by Start when the listen address cannot be bound.
	ErrListen = errors.New("bootstrapserver: listen failed")

	// ErrAlreadyStarted is returned by every Start after the one that
	// succeeded. A Server is single-use.
	ErrAlreadyStarted = errors.New("bootstrapserver: already started")

	// ErrNotStarted is returned by Stop before Start has succeeded.
	ErrNotStarted = errors.New("bootstrapserver: not started")

	// ErrShutdownIncomplete is returned by Stop when its context ends while a
	// connection is still open. That connection may still use the server's key.
	ErrShutdownIncomplete = errors.New("bootstrapserver: shutdown incomplete")

	// ErrBundleUnavailable is returned by LoadBundle when the provider gives no
	// bundle or one that does not parse.
	ErrBundleUnavailable = errors.New("bootstrapserver: CA bundle unavailable")

	// ErrBundleEmpty is returned by LoadBundle for a bundle that holds no
	// certificate.
	ErrBundleEmpty = errors.New("bootstrapserver: CA bundle holds no certificate")

	// ErrBundleTooLarge is returned by LoadBundle for a bundle over
	// spkipin.MaxResponseSize, which every client refuses.
	ErrBundleTooLarge = errors.New("bootstrapserver: CA bundle is over the size limit")
)

// Error is this package's error type. errors.Is matches both Kind and Err.
type Error struct {
	// Kind is the sentinel that classifies the failure. Always set.
	Kind error

	// Detail is optional context.
	Detail string

	// Err is the underlying cause, if any.
	Err error
}

// Error renders "<kind>[: detail][: cause]".
func (e *Error) Error() string {
	parts := []string{e.Kind.Error()}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	if e.Err != nil {
		parts = append(parts, e.Err.Error())
	}
	return strings.Join(parts, ": ")
}

// Unwrap returns the sentinel and the cause.
func (e *Error) Unwrap() []error {
	if e.Err == nil {
		return []error{e.Kind}
	}
	return []error{e.Kind, e.Err}
}
