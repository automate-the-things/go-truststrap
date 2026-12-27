// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package licencestatement

// ReadError is returned when a tracked file cannot be read, so its licence
// statement is unknown.
type ReadError struct {
	// Path is the file.
	Path string

	// Err is the underlying I/O failure.
	Err error
}

func (e *ReadError) Error() string {
	return "licencestatement: cannot read " + e.Path + ": " + e.Err.Error()
}

func (e *ReadError) Unwrap() error { return e.Err }
