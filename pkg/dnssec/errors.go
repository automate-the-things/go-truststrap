// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"errors"
	"fmt"
)

// ErrIndeterminate marks, for a caller that decides whether to try again, a lookup that ended without an answer: a timeout, a
// server failure, no server of a zone reachable, or a limit reached. It is
// never an answer that a name or a type does not exist.
var ErrIndeterminate = errors.New("dnssec: indeterminate")

// indeterminateError is a lookup that ended without an answer, with the
// reason and the cause. errors.Is(err, errIndeterminate) holds for it.
type indeterminateError struct {
	reason string
	err    error
}

func (e *indeterminateError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("dnssec: indeterminate: %s", e.reason)
	}
	return fmt.Sprintf("dnssec: indeterminate: %s: %v", e.reason, e.err)
}

func (e *indeterminateError) Unwrap() error { return e.err }

// Is reports errIndeterminate as matching every indeterminateError.
func (e *indeterminateError) Is(target error) bool { return target == ErrIndeterminate }

// LimitError is a compiled-in limit a lookup reached; a caller needs its type to
// tell which. A lookup that reaches
// one stops; the limit is named in the error, and the lookup is
// indeterminate, never an answer.
type LimitError struct {
	// Limit is the limit's name.
	Limit string
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("dnssec: lookup stopped at the %s limit", e.Limit)
}

// stopsLookup reports whether err ends the whole lookup rather than one
// server's attempt or one proof: a limit reached, the lookup's context done, or
// an NSEC3 proof a strict FIPS build cannot check.
func stopsLookup(err error) bool {
	var le *LimitError
	return errors.As(err, &le) || errors.Is(err, errLookupDone) || errors.Is(err, errNSEC3Strict)
}

// errLookupDone marks a query or a check not made because the lookup's context
// ended.
var errLookupDone = errors.New("dnssec: lookup ended")

// ErrBogus marks, for a caller that reports a forgery or a broken zone, data that does not validate: a signature or a proof that is
// missing or false where the chain of trust says there must be one.
var ErrBogus = errors.New("dnssec: bogus")

// bogusf returns an error that errBogus matches.
func bogusf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBogus}, a...)...)
}
