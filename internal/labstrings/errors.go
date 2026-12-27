// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package labstrings

import "strconv"

// The gate distinguishes "this tree has a violation" from "this gate could not
// run": a finding is a value, never an error. The types below carry what a caller
// needs to fix a gate that could not run. A malformed line in the patterns file
// is a *PatternsFileError; a patterns file that cannot be opened, or that is not
// an absolute path to a small regular file, gives an error with no type of its
// own.

// ListError is returned by TrackedFiles and ScanRepo when git cannot list the
// tracked files. The gate reads the git index because that is the ship manifest,
// so a tree with no index -- an extracted tarball, a module cache entry -- cannot
// be gated, and says so.
type ListError struct {
	// Root is the directory git was asked about.
	Root string

	// Stderr is what git said, for example that Root is not a work tree. It
	// is empty when git could not be started; Err then says why.
	Stderr string

	// Err is the underlying failure to start git, or its exit status.
	Err error
}

// Error names the directory, the cause and what git said.
func (e *ListError) Error() string {
	msg := "labstrings: cannot list tracked files in " + e.Root + ": " + e.Err.Error()
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	return msg
}

// Unwrap returns Err.
func (e *ListError) Unwrap() error { return e.Err }

// ReadError is returned when a file the gate has to look at cannot be read. A
// tracked file that is absent from the working tree is skipped and gives no
// error; any other failure does, so an unreadable file is never a silent pass.
// LoadExemptions also returns it when ExemptFile is missing or unreadable.
type ReadError struct {
	// Path is the file that could not be read, joined to the root the caller
	// gave. From ParseExemptions it is ExemptFile.
	Path string

	// Err is the underlying I/O failure.
	Err error
}

// Error names the file and the cause.
func (e *ReadError) Error() string {
	return "labstrings: cannot read " + e.Path + ": " + e.Err.Error()
}

// Unwrap returns Err.
func (e *ReadError) Unwrap() error { return e.Err }

// noReasonProblem is the Problem of an entry without a reason, in any of the lists.
const noReasonProblem = "no reason given"

// AllowRuleError is returned when an AllowRule or a ForbiddenRule is not usable.
// The rules are the gate's own configuration: an unexplained allow-list entry
// silently accepts whatever it covers, and a malformed pattern matches nothing,
// so either fails the gate instead.
type AllowRuleError struct {
	// List names the list that holds the entry: "allow-list" for an AllowRule,
	// "forbidden-file list" for a ForbiddenRule.
	List string

	// Index is the entry's 0-based position in the list.
	Index int

	// Path is the entry's path pattern, empty if that is the defect.
	Path string

	// Problem says what is wrong with the entry.
	Problem string
}

// Error names the list, the entry and the problem.
func (e *AllowRuleError) Error() string {
	return "labstrings: " + e.List + " entry " + strconv.Itoa(e.Index) + " (" + e.Path + "): " + e.Problem
}

// ReportError is returned by Report when the report cannot be written. The
// report is the gate's product, so a write failure must not go unnoticed.
type ReportError struct {
	// Err is the underlying write failure.
	Err error
}

// Error gives the cause.
func (e *ReportError) Error() string {
	return "labstrings: cannot write report: " + e.Err.Error()
}

// Unwrap returns Err.
func (e *ReportError) Unwrap() error { return e.Err }

// ExemptionError is returned by ParseExemptions and LoadExemptions when an entry
// of the exemption list has no reason or repeats a path. An exemption widens the
// gate, so each one has to be explained, once.
type ExemptionError struct {
	// Line is the entry's 1-based line in the exemption file.
	Line int

	// Path is the entry's path.
	Path string

	// Problem says what is wrong with the entry.
	Problem string
}

// Error names ExemptFile, the line, the path and the problem.
func (e *ExemptionError) Error() string {
	return "labstrings: " + ExemptFile + ":" + strconv.Itoa(e.Line) + " (" + e.Path + "): " + e.Problem
}
