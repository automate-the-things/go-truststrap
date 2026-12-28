// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package labstrings

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// ExemptFile is the name of the committed list of binary and oversize tracked
// files that are published anyway, each with a one-line reason. It lives at the
// repository root so it is reviewed with every change that adds to it.
const ExemptFile = "releasability-exempt.txt"

// binarySniff is how much of a file is inspected for a NUL byte (8 KiB). Git
// calls a file binary by a similar test.
const binarySniff = 8 << 10

// MaxTextSize is the size in bytes (1 MiB) of the largest tracked file the gate
// accepts as reviewable text. Nothing hand-written in this tree comes near it; a
// larger file is most likely generated output or a capture, which a person has to
// look at before it is published.
const MaxTextSize = 1 << 20

// Exemption is one entry of ExemptFile: an exact tracked path and why it may be
// published although the gate cannot vouch for its content.
type Exemption struct {
	// Path is slash-separated and relative to the repository root. In
	// ExemptFile it ends at the first white space, and a line that starts with
	// "#" is a comment. So a path that contains white space or starts with "#"
	// cannot be listed: the file has to be renamed first.
	Path string

	// Reason is the one-line justification. It is required.
	Reason string
}

// ParseExemptions reads ExemptFile's format: one `<path> <reason>` per line,
// blank lines and `#` comments ignored. A path with no reason, or a path listed
// twice, is an *ExemptionError: an unexplained exemption is a silent skip, which
// is exactly what the list exists to prevent. A failure to read r, or a line too
// long for a bufio.Scanner, is a *ReadError. The paths are not checked here;
// Unscannable reports the ones that name no binary or oversize file.
func ParseExemptions(r io.Reader) ([]Exemption, error) {
	var out []Exemption
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		path := strings.Fields(line)[0]
		reason := strings.TrimSpace(strings.TrimPrefix(line, path))
		switch {
		case reason == "":
			return nil, &ExemptionError{Line: n, Path: path, Problem: noReasonProblem}
		case seen[path]:
			return nil, &ExemptionError{Line: n, Path: path, Problem: "listed more than once"}
		}
		seen[path] = true
		out = append(out, Exemption{Path: path, Reason: reason})
	}
	if err := sc.Err(); err != nil {
		return nil, &ReadError{Path: ExemptFile, Err: err}
	}
	return out, nil
}

// LoadExemptions reads ExemptFile from the directory root and parses it with
// ParseExemptions. The file must exist, even if it lists nothing: a gate whose
// exemption list can go missing unnoticed has no fixed configuration. A missing
// or unreadable file is a *ReadError.
func LoadExemptions(root string) ([]Exemption, error) {
	p := filepath.Join(root, ExemptFile)
	f, err := os.Open(p) // #nosec G304 -- a fixed name under the gated root
	if err != nil {
		return nil, &ReadError{Path: p, Err: err}
	}
	defer func() { _ = f.Close() }()
	return ParseExemptions(f)
}

// Unscannable reports every tracked regular file the gate cannot vouch for as
// text -- binary (a NUL in its first 8 KiB) or larger than MaxTextSize -- that
// is not listed in exempt, and every exemption that names no such file. Scan does
// not leave these files out; this check exists because a pattern scan of a blob
// or a huge capture is no evidence it is clean, so publishing one is a decision a
// person has to write down.
//
// files are slash-separated and relative to root. One that is absent from the
// work tree is skipped, as Scan skips it, so an exemption for it is reported as
// stale. A symlink or other file that is not regular is skipped too. Anything
// else that cannot be read is a *ReadError, never a pass.
func Unscannable(root string, files []string, exempt []Exemption) ([]ForbiddenFinding, error) {
	listed := make(map[string]bool, len(exempt))
	for _, e := range exempt {
		listed[e.Path] = true
	}
	used := map[string]bool{}
	var findings []ForbiddenFinding
	for _, name := range files {
		why, err := unscannableReason(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return nil, err
		}
		if why == "" {
			continue
		}
		if listed[name] {
			used[name] = true
			continue
		}
		fix := "remove it from the index with `git rm --cached`, or, to publish it, "
		if !listable(name) {
			fix += "rename it so that its path has no white space and does not start with \"#\", then "
		}
		findings = append(findings, ForbiddenFinding{
			Path:   name,
			Rule:   "unscannable",
			Reason: why + ", so the gate cannot vouch for it as text",
			Fix:    fix + "list it with a one-line reason in " + ExemptFile,
		})
	}
	for _, e := range exempt {
		if !used[e.Path] {
			findings = append(findings, ForbiddenFinding{
				Path:   e.Path,
				Rule:   ExemptFile,
				Reason: "the exemption names no binary or oversize file that is tracked and in the work tree",
				Fix:    "remove its line from " + ExemptFile,
			})
		}
	}
	return findings, nil
}

// listable reports whether a line of ExemptFile can name the tracked path name.
// ParseExemptions ends a path at the first white space and skips a line that
// starts with "#".
func listable(name string) bool {
	return !strings.HasPrefix(name, "#") && !strings.ContainsFunc(name, unicode.IsSpace)
}

// unscannableReason says why the file at p cannot be vouched for as text, or ""
// when it can, is absent or is not a regular file. Symlinks are judged by their
// target string, which Scan reads, so they are never unscannable.
func unscannableReason(p string) (string, error) {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", &ReadError{Path: p, Err: err}
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	if info.Size() > MaxTextSize {
		return "larger than " + strconv.Itoa(MaxTextSize) + " bytes", nil
	}
	f, err := os.Open(p) // #nosec G304 -- p is a tracked file under the gated root
	if err != nil {
		return "", &ReadError{Path: p, Err: err}
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, binarySniff)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", &ReadError{Path: p, Err: err}
	}
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return "binary (NUL byte in the first 8 KiB)", nil
	}
	return "", nil
}
