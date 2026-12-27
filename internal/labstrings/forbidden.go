// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package labstrings

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ForbiddenRule names tracked files that must never reach the public tree,
// whatever they contain. Content scanning cannot express these: a build tool's
// test report or a developer tool's settings file is a leak by what it IS, and
// the next copy of one will carry whatever the machine that produced it had in
// its environment.
type ForbiddenRule struct {
	// Path is a slash-separated pattern with the syntax of AllowRule.Path.
	Path string

	// Reason says why no file matching Path may be tracked and, where there is
	// one, what to use instead. It is printed with every finding.
	Reason string
}

// DefaultForbidden is the set of files this repository must not track. No entry
// has a waiver, because the remedy is always to untrack the file.
var DefaultForbidden = []ForbiddenRule{
	{
		Path: "CLAUDE.md",
		Reason: "agent context stays out of the published tree; it is kept " +
			"locally and ignored by .gitignore",
	},
	{
		Path:   ".claude/**",
		Reason: "agent configuration stays out of the published tree",
	},
	{
		Path:   ".serena/**",
		Reason: "agent working notes stay out of the published tree",
	},
	{
		Path: "**/*.sh",
		Reason: "this repository carries no shell scripts: write the tool " +
			"in Go, or as a Makefile recipe",
	},
	{
		Path: "**/*.bat",
		Reason: "a Windows command script is a shell script too: write " +
			"the tool in Go, or as a Makefile recipe",
	},
	{
		Path: "**/*.cmd",
		Reason: "a Windows command script is a shell script too: write " +
			"the tool in Go, or as a Makefile recipe",
	},
	{
		Path: "sdk/*/build/**",
		Reason: "SDK build output is generated, and its test reports carry the " +
			"building machine's environment",
	},
	{
		Path:   "sdk/*/.gradle/**",
		Reason: "Gradle's per-checkout cache is generated state, not source",
	},
	{
		Path: ".github/workflows/task-worker.yml",
		Reason: "this workflow serves a private automation system and is of no " +
			"use in the published tree",
	},
}

// ForbiddenFinding is one file that ForbiddenFiles, ShellScripts or Unscannable
// reports. It must be dealt with before this tree can be published.
type ForbiddenFinding struct {
	// Path is slash-separated and relative to the repository root.
	Path string

	// Rule says what the file was reported for: the pattern it matched
	// (ForbiddenFiles), "#!" and the interpreter's name (ShellScripts),
	// "unscannable" for a binary or oversize file, or ExemptFile for a stale
	// exemption (Unscannable).
	Rule string

	// Reason explains the finding.
	Reason string

	// Fix says how to resolve the finding. It differs by kind: a forbidden file
	// or a shell script has to be untracked, a binary or oversize file can be
	// exempted instead, and a stale exemption is removed from ExemptFile.
	Fix string
}

// String renders the finding on one line: the path, the rule, the reason and the
// fix.
func (f ForbiddenFinding) String() string {
	return fmt.Sprintf("%s: [forbidden-file] rule %q -- %s. Fix: %s", f.Path, f.Rule, f.Reason, f.Fix)
}

// untrackFix is the Fix for a file that must not be tracked at all.
const untrackFix = "remove it from the index with `git rm --cached`, and add it " +
	"to .gitignore if you still need it locally"

// forbiddenListName is AllowRuleError.List for a ForbiddenRule.
const forbiddenListName = "forbidden-file list"

// ForbiddenFiles reports every name in files that matches a rule, once each, with
// the first rule it matches. It looks at the names only and opens no file.
//
// Rules are validated first, for the same reason the allow-list is: a malformed
// pattern matches nothing, and a gate that silently matches nothing is not a
// gate. A rule with no path, no reason or a malformed pattern gives an
// *AllowRuleError.
func ForbiddenFiles(files []string, rules []ForbiddenRule) ([]ForbiddenFinding, error) {
	for i, r := range rules {
		if r.Path == "" {
			return nil, &AllowRuleError{List: forbiddenListName, Index: i, Problem: "no path pattern"}
		}
		if r.Reason == "" {
			return nil, &AllowRuleError{List: forbiddenListName, Index: i, Path: r.Path, Problem: "no reason given"}
		}
		if err := validatePattern(r.Path); err != nil {
			return nil, &AllowRuleError{List: forbiddenListName, Index: i, Path: r.Path, Problem: "malformed path pattern: " + err.Error()}
		}
	}
	var findings []ForbiddenFinding
	for _, name := range files {
		for i, r := range rules {
			ok, err := MatchPath(r.Path, name)
			if err != nil {
				return nil, &AllowRuleError{List: forbiddenListName, Index: i, Path: r.Path, Problem: "malformed path pattern: " + err.Error()}
			}
			if ok {
				findings = append(findings, ForbiddenFinding{Path: name, Rule: r.Path, Reason: r.Reason, Fix: untrackFix})
				break
			}
		}
	}
	return findings, nil
}

// shellInterpreters are the interpreters whose scripts this repository does not
// carry. A name rule cannot find them all: an init script or a build wrapper
// carries no extension, so ShellScripts reads the interpreter line instead.
var shellInterpreters = map[string]bool{
	"sh": true, "ash": true, "dash": true, "bash": true, "ksh": true,
	"mksh": true, "zsh": true, "csh": true, "tcsh": true, "fish": true,
}

// shellScriptReason is printed with every ShellScripts finding.
const shellScriptReason = "this repository carries no shell scripts, " +
	"whatever their name: write the tool in Go, or as a Makefile recipe"

// maxShebang bounds how much of a file ShellScripts uses, in bytes. Linux itself
// reads no more than this of an interpreter line.
const maxShebang = 256

// ShellScripts reports every regular file in files whose first line names a shell
// interpreter, directly (`#!/bin/sh`) or through env (`#!/usr/bin/env bash`). It
// complements the name rules in DefaultForbidden, which cannot see a script with
// no extension. A file listed but absent from the work tree, a symlink and
// anything that is not a regular file are skipped: none of them is a script this
// tree ships.
//
// files are slash-separated and relative to root. Only the first 256 bytes of
// each are read. A file that cannot be read gives a *ReadError and no findings.
func ShellScripts(root string, files []string) ([]ForbiddenFinding, error) {
	var findings []ForbiddenFinding
	for _, name := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		interpreter, err := shebangInterpreter(full)
		if err != nil {
			return nil, err
		}
		if shellInterpreters[interpreter] {
			findings = append(findings, ForbiddenFinding{
				Path:   name,
				Rule:   "#!" + interpreter,
				Reason: shellScriptReason,
				Fix:    untrackFix,
			})
		}
	}
	return findings, nil
}

// shebangInterpreter returns the base name of the interpreter the file at p
// names on its `#!` line, looking through env and its options, or "" when the
// file has no such line, is absent or is not a regular file.
func shebangInterpreter(p string) (string, error) {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", &ReadError{Path: p, Err: err}
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	f, err := os.Open(p) // #nosec G304 -- p is a tracked file under the gated root
	if err != nil {
		return "", &ReadError{Path: p, Err: err}
	}
	defer func() { _ = f.Close() }()

	line, err := bufio.NewReaderSize(io.LimitReader(f, maxShebang), maxShebang).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &ReadError{Path: p, Err: err}
	}
	return interpreterOf(line), nil
}

// interpreterOf parses an interpreter line. `#!/usr/bin/env -S bash -e` names
// bash: env's own options and VAR=value assignments are skipped.
func interpreterOf(line string) string {
	rest, ok := strings.CutPrefix(line, "#!")
	if !ok {
		return ""
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	interpreter := path.Base(fields[0])
	if interpreter != "env" {
		return interpreter
	}
	for _, field := range fields[1:] {
		if strings.HasPrefix(field, "-") || strings.Contains(field, "=") {
			continue
		}
		return path.Base(field)
	}
	return ""
}
