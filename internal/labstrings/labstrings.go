// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package labstrings is the release gate that keeps this repository publicly
// releasable. It takes the list of files from the git index, reads their content
// from the working tree, and checks them in two ways:
//
//   - by line: Scan and ScanRepo report each match of a pattern for a host, an
//     address or a filesystem path that belongs to the private development
//     environment; and
//   - by file: ForbiddenFiles reports files that must never be tracked (tool
//     configuration, build output, shell scripts, internal-only workflows),
//     ShellScripts reports shell scripts whatever their name, and Unscannable
//     reports binary and oversize files that nobody has accepted in writing.
//
// HOW IT RUNS. Two tests of this package are the gate:
// TestTheTrackedTreeIsPubliclyReleasable checks by line, and
// TestTheTrackedTreeCarriesNoForbiddenFile checks by file. `make test` runs them
// with every other test, and `make check-releasability` runs this package alone.
// Each test fails with a list of its findings, or with the error that kept it
// from checking.
//
// WHY THIS IS A GATE AND NOT A CONVENTION. This repository ships publicly: the
// Go module zip, the source tarball and the browsable repository are what is
// tracked here, so anything committed is published. The rule is described in
// docs/public-releasability/engineering.md.
//
// WHAT IS REPORTED, and why each class is a leak rather than a style problem:
//
//   - ClassLabAddress -- a private network address. Unreachable for every
//     public reader, so a copy-pasteable example containing one is broken
//     documentation, and it publishes the operator's network layout.
//   - ClassLabHost -- a private hostname. Same, plus it names the machines an
//     attacker would go looking for.
//   - ClassOwnerPath -- a path under a private home directory or network mount.
//     Meaningless off that one machine, and it can leak the account name.
//
// The patterns file (below) decides what matches, and may add classes.
//
// WHAT TO DO WITH A FINDING. In order of preference:
//
//   - Use a documentation value: RFC 5737 addresses (192.0.2.0/24,
//     198.51.100.0/24, 203.0.113.0/24), RFC 2606 names (example.com,
//     *.example, *.invalid), or a role rather than a machine (`ci-runner-01`,
//     `forge.example.com`).
//   - Move the value out of the tree: a forge address belongs in a CI
//     repository variable, a machine's address in private configuration.
//   - If the value IS the point -- provenance for a benchmark, the host a
//     captured log came from -- waive the line in place (below).
//
// TWO WAYS TO ACCEPT A LINE, both explicit:
//
//   - An inline waiver: the text `lab-string-ok: <reason>` on the offending
//     line or the line immediately above it, in whatever comment syntax the
//     file uses. The justification then lives next to the value it explains.
//     An empty reason is not a waiver.
//   - An entry in DefaultAllowList, for whole trees and for files that cannot
//     carry a comment. Each entry carries the classes it accepts and a reason;
//     see allowlist.go.
//
// A forbidden FILE has no waiver: the fix is to untrack it. A binary or oversize
// file is accepted by an entry with a reason in ExemptFile.
//
// THE PATTERNS FILE. The lab's own values cannot be written down in the tree
// this gate keeps them out of, so the patterns live in an untracked file whose
// path is in the LABSTRINGS_PATTERNS environment variable (PatternsEnv). It is
// read once, when the package is initialized. The path must be absolute and name
// a regular file, not a symlink, of at most 1 MiB. Each line is
//
//	class<TAB>regexp
//
// where class is a label (a lowercase letter, then up to 31 lowercase letters,
// digits or hyphens) and regexp is RE2 syntax (regexp.Compile). The file states
// the classes: lab-address, lab-host and owner-path are the ones this package
// names, with specific guidance, and any other class carries general guidance.
// Blank lines and lines starting with # are skipped. A regexp that can match
// more than 1042 bytes is refused. The literal every match must contain, which
// the cheap pre-scan searches for, is derived from the regexp.
//
// A file that cannot be loaded makes Scan and ScanRepo fail; for a malformed
// line the error is a *PatternsFileError with the line number. With the variable
// unset or empty there are no patterns, and Scan and ScanRepo report nothing: a
// pass then says nothing about the content of the tree. The checks by file do
// not need the patterns.
//
// WHERE THIS LIVES. A package under internal/ because it is repository tooling
// that no consumer of this library may import, and because `make test` tests
// every package.
//
// THE SCAN IS TEXTUAL, deliberately: it uses no build tags and no parser, so it
// also reads a package that does not compile, and it covers Markdown, YAML,
// Dockerfiles and Kotlin as readily as Go.
package labstrings

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Class groups the findings by what the matched text leaks. It is a string so a
// report, an allow-list entry and a test name all spell it the same way.
type Class string

const (
	// ClassLabAddress is an address on the private development network.
	ClassLabAddress Class = "lab-address"

	// ClassLabHost is the hostname of a private development machine.
	ClassLabHost Class = "lab-host"

	// ClassOwnerPath is a filesystem path that exists only on a private
	// machine or network mount.
	ClassOwnerPath Class = "owner-path"
)

// classes is every class this package names, the ones with specific guidance.
// The patterns file states the classes in force, and may name others; classes
// is fixed, not derived from the loaded patterns, so an allow-list rule naming
// one of these stays valid on a machine that has no patterns file.
var classes = []Class{ClassLabAddress, ClassLabHost, ClassOwnerPath}

// classLabel is the form a class field in the patterns file must have.
var classLabel = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// defaultGuidance is the remediation advice for a class the patterns file
// states but this package does not name.
const defaultGuidance = "remove the value, or replace it with a documentation value: an RFC 5737 address, a name under .example.com, or a repository-relative path"

// classGuidance is the remediation advice for each class. The patterns file
// carries no advice, only the class a pattern belongs to.
var classGuidance = map[Class]string{
	ClassLabAddress: "use an RFC 5737 documentation address (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or a name under .example.com",
	ClassLabHost:    "name the role, not the machine: ci-runner-01, forge.example.com, truststrap.example.com",
	ClassOwnerPath:  "make the path relative to the repository root, or use /var/lib, /srv, /home/agent",
}

// waiverPrefix marks a line whose lab value is the point of the line. The text
// after it is the reason and must not be empty.
const waiverPrefix = "lab-string-ok:"

// Pattern is one rule the scanner applies to every line.
type Pattern struct {
	// Class says what a match leaks.
	Class Class

	// Expr matches the offending text. It matches the value, not the whole
	// line, so the report can quote exactly what has to change.
	Expr *regexp.Regexp

	// Needle is a lowercase literal that the sieve looks for in the lowercased
	// text before it runs any Expr, because a substring search is much cheaper
	// than a regexp. needleOf derives it from Expr itself, so it cannot drift
	// from the expression. When needleOf finds no literal, Needle is empty, and
	// the sieve then skips nothing.
	Needle string

	// Guidance is what to do about a match. Report prints it.
	Guidance string
}

// PatternsEnv names the environment variable that holds the absolute path of the
// patterns file. It is read once, when the package is initialized. The file is
// not tracked: the lab's own values are exactly what this gate keeps out of the
// public tree, so they cannot be written down in it.
const PatternsEnv = "LABSTRINGS_PATTERNS"

// maxPatternsFileSize caps the patterns file at 1 MiB: it is a short list, and
// a larger file is not the one the operator meant to name.
const maxPatternsFileSize = 1 << 20

// patterns is the rule set, loaded once at startup from the file PatternsEnv
// names. patternsErr is the loader's error, which Scan and ScanRepo return.
//
// A pattern in that file should name the private value precisely, for example
// the one subnet in use: tests in this tree use RFC 1918 addresses as sample
// values, and a pattern for a whole private range would report those too.
var patterns, patternsErr = loadPatterns(os.Getenv(PatternsEnv))

// sieveNeedles is every pattern's Needle, in the form the sieve wants them.
// Almost no text in this tree contains a lab value, so settling "there is
// nothing here" has to be cheap: the patterns run only on text that contains at
// least one of the needles.
var sieveNeedles = needlesOf(patterns)

// loaded is the set of classes the loaded patterns use, and inForce is that
// set joined with classes: the classes an allow-list rule may name.
var loaded, inForce = classSets(patterns)

// loadedClasses is the set of classes ps uses.
func loadedClasses(ps []Pattern) map[Class]bool {
	set := make(map[Class]bool, len(ps))
	for _, p := range ps {
		set[p.Class] = true
	}
	return set
}

// classSets returns loadedClasses(ps) and its union with classes.
func classSets(ps []Pattern) (loaded, inForce map[Class]bool) {
	loaded = loadedClasses(ps)
	inForce = make(map[Class]bool, len(classes)+len(loaded))
	for _, c := range classes {
		inForce[c] = true
	}
	for c := range loaded {
		inForce[c] = true
	}
	return loaded, inForce
}

func needlesOf(ps []Pattern) [][]byte {
	needles := make([][]byte, 0, len(ps))
	for _, p := range ps {
		needles = append(needles, []byte(p.Needle))
	}
	return needles
}

// setPatterns replaces the rule set and returns a function that restores the
// previous one. It is the tests' hook: the real patterns are not in the tree.
func setPatterns(ps []Pattern) (restore func()) {
	oldPatterns, oldNeedles, oldErr := patterns, sieveNeedles, patternsErr
	oldLoaded, oldInForce := loaded, inForce
	patterns, sieveNeedles, patternsErr = ps, needlesOf(ps), nil
	loaded, inForce = classSets(ps)
	return func() {
		patterns, sieveNeedles, patternsErr = oldPatterns, oldNeedles, oldErr
		loaded, inForce = oldLoaded, oldInForce
	}
}

// PatternsFileError reports a malformed line in the patterns file. Scan and
// ScanRepo return it. Path is the file as PatternsEnv gives it, Line is 1-based,
// and Problem says what is wrong. Problem does not quote the line, which may hold
// a private value.
type PatternsFileError struct {
	Path    string
	Line    int
	Problem string
}

// Error names the file, the line and the problem.
func (e *PatternsFileError) Error() string {
	return fmt.Sprintf("labstrings: patterns file %s:%d: %s", e.Path, e.Line, e.Problem)
}

// loadPatterns reads the patterns file at path. An empty path means no file:
// the scanner then has no lab patterns and reports nothing.
func loadPatterns(path string) ([]Pattern, error) {
	if path == "" {
		return nil, nil
	}
	// The path comes from the environment, so it is checked before it is
	// read: an absolute path to a regular file (a symlink is refused, not
	// followed) no larger than a patterns file has any reason to be.
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("labstrings: patterns file %s: not an absolute path", clean)
	}
	info, err := os.Lstat(clean) // #nosec G703 -- a stat of the cleaned absolute path, to validate it
	if err != nil {
		return nil, fmt.Errorf("labstrings: patterns file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("labstrings: patterns file %s: not a regular file", clean)
	}
	if info.Size() > maxPatternsFileSize {
		return nil, fmt.Errorf("labstrings: patterns file %s: larger than %d bytes", clean, maxPatternsFileSize)
	}
	data, err := os.ReadFile(clean) // #nosec G304 G703 -- the operator's own patterns file, validated above
	if err != nil {
		return nil, fmt.Errorf("labstrings: patterns file: %w", err)
	}
	return parsePatterns(path, data)
}

// parsePatterns parses the patterns file format described in the package
// documentation. path only labels errors.
func parsePatterns(path string, data []byte) ([]Pattern, error) {
	var ps []Pattern
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		class, expr, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, &PatternsFileError{Path: path, Line: i + 1, Problem: "want class<TAB>regexp"}
		}
		// The problems are fixed strings: the file holds the lab's own
		// values, and an error quoting a field would print them.
		if !classLabel.MatchString(class) {
			return nil, &PatternsFileError{Path: path, Line: i + 1, Problem: "malformed class field"}
		}
		if expr == "" {
			return nil, &PatternsFileError{Path: path, Line: i + 1, Problem: "empty regexp"}
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, &PatternsFileError{Path: path, Line: i + 1, Problem: "invalid regexp"}
		}
		if n, ok := maxMatchLen(re); !ok || n+1 >= windowLookahead {
			return nil, &PatternsFileError{Path: path, Line: i + 1, Problem: fmt.Sprintf(
				"a match may be longer than %d bytes; the scan windows cannot see it whole", windowLookahead-2)}
		}
		ps = append(ps, newPattern(Class(class), re))
	}
	return ps, nil
}

// newPattern builds a Pattern of class c around re, deriving its Needle and
// its Guidance.
func newPattern(c Class, re *regexp.Regexp) Pattern {
	guidance, ok := classGuidance[c]
	if !ok {
		guidance = defaultGuidance
	}
	return Pattern{Class: c, Expr: re, Needle: needleOf(re), Guidance: guidance}
}

// needleOf returns the mandatoryLiteral of re, lowercased for the case-folded
// sieve, or "" when there is none.
func needleOf(re *regexp.Regexp) string {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return ""
	}
	return strings.ToLower(mandatoryLiteral(tree.Simplify()))
}

// maxMatchLen returns the most bytes a match of re can span, and false when a
// repeat with no upper bound makes it unbounded.
func maxMatchLen(re *regexp.Regexp) (int, bool) {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return 0, false
	}
	return maxLen(tree)
}

func maxLen(re *syntax.Regexp) (int, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			n += runeLen(r, re.Flags&syntax.FoldCase != 0)
		}
		return n, true
	case syntax.OpCharClass:
		n := 0
		for i := 1; i < len(re.Rune); i += 2 {
			n = max(n, utf8.RuneLen(re.Rune[i]))
		}
		return n, true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax, true
	case syntax.OpCapture, syntax.OpQuest:
		return maxLen(re.Sub[0])
	case syntax.OpRepeat:
		if re.Max < 0 {
			return 0, false
		}
		n, ok := maxLen(re.Sub[0])
		return n * re.Max, ok
	case syntax.OpStar, syntax.OpPlus:
		return 0, false
	case syntax.OpConcat, syntax.OpAlternate:
		total := 0
		for _, sub := range re.Sub {
			n, ok := maxLen(sub)
			if !ok {
				return 0, false
			}
			if re.Op == syntax.OpConcat {
				total += n
			} else {
				total = max(total, n)
			}
		}
		return total, true
	}
	// The empty-width operators: anchors and word boundaries.
	return 0, true
}

// runeLen is the encoded length of r, or with fold set the longest encoding
// among the runes that fold to it (k also matches the three-byte Kelvin sign).
func runeLen(r rune, fold bool) int {
	n := utf8.RuneLen(r)
	if fold {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			n = max(n, utf8.RuneLen(f))
		}
	}
	return n
}

// mandatoryLiteral returns the longest literal run it can show to be part of
// every match of re, or "" when it finds none. It does not look inside an
// alternation or an optional part.
func mandatoryLiteral(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCapture, syntax.OpPlus:
		return mandatoryLiteral(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return mandatoryLiteral(re.Sub[0])
		}
	case syntax.OpConcat:
		best := ""
		for _, sub := range re.Sub {
			if lit := mandatoryLiteral(sub); len(lit) > len(best) {
				best = lit
			}
		}
		return best
	}
	return ""
}

// mayContainLabValue reports whether any pattern could possibly match inside
// content. Case is folded because a hostname is as likely to appear shouted in a
// log line as lowercased in a config file.
func mayContainLabValue(content []byte) bool {
	folded := bytes.ToLower(content)
	for _, needle := range sieveNeedles {
		if bytes.Contains(folded, needle) {
			return true
		}
	}
	return false
}

// Finding is one match of a pattern, on a line that must change before this tree
// can be published. A line with several matches gives several findings.
//
// Match and Excerpt hold the private value itself: do not print them where the
// output can become public. String and Report leave them out.
type Finding struct {
	// Path is slash-separated and relative to the scan root.
	Path string

	// Line is 1-based, so the report is clickable.
	Line int

	// Class says what the matched text leaks.
	Class Class

	// Match is the offending text exactly as it appears.
	Match string

	// Excerpt is the start of the line, trimmed of surrounding space and cut
	// to 160 bytes plus " ...". For a line too long to scan in one piece it is
	// taken from the text around the match instead. Control characters other
	// than a tab, and bytes that are not UTF-8, are shown as '.'.
	Excerpt string

	// Guidance is the pattern's remediation advice.
	Guidance string
}

// String renders a finding in the file:line:message form every editor and every
// CI log viewer already knows how to jump to. It names the path, the line and
// the class only: the matched text and the excerpt around it are the very value
// that must not be published, and a CI log is published.
func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: [%s]", f.Path, f.Line, f.Class)
}

// excerptLimit bounds Finding.Excerpt, in bytes. A minified bundle can be one
// very long line, and an excerpt of it has to stay readable.
const excerptLimit = 160

// readChunk is how much of a file the scanner reads at a time.
// Every file it scans is read to its end whatever its size or content -- a gate
// that skipped large or binary files would pass a tracked capture or blob whose
// metadata names a private machine -- so the file is streamed, and a line longer than
// this is scanned as overlapping windows of it.
const readChunk = 64 << 10

// windowLookahead is how many bytes of a window are held back for the next one
// so that a match starting near the window's end is seen whole, with the byte
// after it that `\b` needs. It is the longest match the loader accepts (1042
// bytes) plus that byte, plus one. The loader refuses a pattern that can match
// more, and TestPatterns_MatchesFitTheWindowOverlap pins that for the test
// patterns.
const windowLookahead = 1044

// windowLookbehind is how many bytes before a window's own region are kept so
// that a `\b` at the region's first byte sees the real byte in front of it.
const windowLookbehind = 64

// ScanRepo is the content half of the gate: it lists the tracked files under root
// and reports every pattern match in them that is neither waived in place nor
// covered by DefaultAllowList. It returns the errors of TrackedFiles and Scan.
//
// With no patterns file named in PatternsEnv it reports nothing.
func ScanRepo(root string) ([]Finding, error) {
	files, err := TrackedFiles(root)
	if err != nil {
		return nil, err
	}
	return Scan(root, files, DefaultAllowList)
}

// TrackedFiles lists the files git has in the index at root, sorted,
// slash-separated and relative to root. The index is the right manifest: a file
// is published because it is tracked, and untracked working-tree litter is
// nobody's release problem.
//
// It runs git, which must be on PATH. If git cannot be run or fails, for example
// because root is not in a work tree, the error is a *ListError.
func TrackedFiles(root string) ([]string, error) {
	// The root goes in Dir rather than `-C`: every argument stays a constant,
	// so nothing a caller passes can become a git option.
	cmd := exec.CommandContext(context.Background(), "git", "ls-files", "-z", "--cached")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, &ListError{Root: root, Stderr: strings.TrimSpace(stderr.String()), Err: err}
	}
	var files []string
	for _, name := range strings.Split(string(out), "\x00") {
		if name != "" {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files, nil
}

// Scan reports the pattern matches in the named files, which are slash-separated
// and relative to root, in the order the files are given. Matches on a line that
// carries a waiver, on the line right after one, or of a class that rules accept
// for the file are left out.
//
// It returns an error, and no findings, when the patterns file could not be
// loaded, when a rule is unusable (*AllowRuleError; see ValidateAllowList) or
// when a file cannot be read (*ReadError).
//
// A file is read to its end, text or binary, however large: memory stays
// bounded because the file is streamed. For a symlink the target path is
// scanned, not the file it points to. Three kinds of file are skipped: one
// absent from the working tree, because a deletion in progress has no content to
// publish; one that is neither a regular file nor a symlink, such as a
// submodule; and one for which rules accept every class of the loaded patterns.
// With no patterns loaded, that last case is every file, and nothing is read.
func Scan(root string, files []string, rules []AllowRule) ([]Finding, error) {
	if patternsErr != nil {
		return nil, patternsErr
	}
	if err := ValidateAllowList(rules); err != nil {
		return nil, err
	}
	var findings []Finding
	for _, name := range files {
		accepted := acceptedClasses(rules, name)
		if acceptsAll(accepted, loaded) {
			// Every class of the loaded patterns is allowed here;
			// reading the file cannot produce a finding.
			continue
		}
		found, err := scanFile(root, name, accepted)
		if err != nil {
			return nil, err
		}
		findings = append(findings, found...)
	}
	return findings, nil
}

// acceptsAll reports whether accepted holds every class in want.
func acceptsAll(accepted, want map[Class]bool) bool {
	for c := range want {
		if !accepted[c] {
			return false
		}
	}
	return true
}

// scanFile scans one tracked file. A symlink's own target is its content: that
// string is what git stores and what a clone reproduces.
func scanFile(root, name string, accepted map[Class]bool) ([]Finding, error) {
	path := filepath.Join(root, filepath.FromSlash(name))
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, &ReadError{Path: path, Err: err}
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			return nil, &ReadError{Path: path, Err: err}
		}
		return scanStream(name, strings.NewReader(target), accepted)
	case !info.Mode().IsRegular():
		// A submodule gitlink or a device has no content in this tree.
		return nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- the path is a tracked file under the scan root
	if err != nil {
		return nil, &ReadError{Path: path, Err: err}
	}
	findings, scanErr := scanStream(name, f, accepted)
	closeErr := f.Close()
	if scanErr != nil {
		var readErr *ReadError
		if errors.As(scanErr, &readErr) && readErr.Path == "" {
			readErr.Path = path
		}
		return nil, scanErr
	}
	if closeErr != nil {
		return nil, &ReadError{Path: path, Err: closeErr}
	}
	return findings, nil
}

// lineState is what the scanner carries through the windows of one line.
type lineState struct {
	number   int
	findings []Finding
	waived   bool
	windows  int
	carry    []byte
}

// scanStream applies every pattern whose class is not accepted to every line of
// r. A window is at most readChunk plus the overlap, whatever the length of the
// stream or of any one line in it, so only the findings can grow with the input.
// A read failure is a *ReadError with no Path, which the caller fills in.
func scanStream(name string, r io.Reader, accepted map[Class]bool) ([]Finding, error) {
	br := bufio.NewReaderSize(r, readChunk)
	var findings []Finding
	prevWaived := false
	line := lineState{number: 1}
	for {
		piece, err := br.ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, &ReadError{Err: err}
		}
		final := !errors.Is(err, bufio.ErrBufferFull)
		window := make([]byte, 0, len(line.carry)+len(piece))
		window = append(append(window, line.carry...), piece...)
		scanWindow(name, window, final, accepted, &line)
		if final {
			if !line.waived && !prevWaived {
				findings = append(findings, line.findings...)
			}
			prevWaived = line.waived
			if errors.Is(err, io.EOF) {
				return findings, nil
			}
			line = lineState{number: line.number + 1}
		}
	}
}

// scanWindow scans one window of the current line. The window is the carry
// kept from the previous window followed by newly read bytes. It owns the
// matches that START in its own region: from windowLookbehind into the carry
// (0 for the line's first window) to windowLookahead short of its end (its end,
// for the line's last window). Consecutive regions tile the line, and every
// match starting in a region lies whole inside the window with a byte of
// context either side, so each match is reported exactly once and exactly as
// it appears.
func scanWindow(name string, window []byte, final bool, accepted map[Class]bool, line *lineState) {
	text := window
	if final {
		text = bytes.TrimSuffix(text, []byte("\n"))
	}
	ownFrom := 0
	if line.windows > 0 {
		ownFrom = windowLookbehind
	}
	ownTo := len(text)
	if !final {
		ownTo = len(text) - windowLookahead
	}
	whole := line.windows == 0 && final
	if waived(string(text)) {
		line.waived = true
	}
	if mayContainLabValue(text) {
		for _, p := range patterns {
			if accepted[p.Class] {
				continue
			}
			for _, loc := range p.Expr.FindAllIndex(text, -1) {
				if loc[0] < ownFrom || loc[0] >= ownTo {
					continue
				}
				quoted := string(text)
				if !whole {
					quoted = string(text[max(0, loc[0]-excerptLimit/2):min(len(text), loc[1]+excerptLimit/2)])
				}
				line.findings = append(line.findings, Finding{
					Path:     name,
					Line:     line.number,
					Class:    p.Class,
					Match:    string(text[loc[0]:loc[1]]),
					Excerpt:  excerpt(quoted),
					Guidance: p.Guidance,
				})
			}
		}
	}
	if !final {
		keep := windowLookbehind + windowLookahead
		line.carry = append(line.carry[:0:0], window[len(window)-keep:]...)
	}
	line.windows++
}

// waived reports whether a line carries an inline waiver with a reason. The
// reason is what makes it a waiver: `lab-string-ok:` on its own says only that
// somebody wanted the gate to stop talking.
func waived(line string) bool {
	idx := strings.Index(line, waiverPrefix)
	if idx < 0 {
		return false
	}
	reason := strings.TrimSpace(line[idx+len(waiverPrefix):])
	// Trim the comment closers the host syntaxes need, so a reason that ends
	// at `-->` or `*/` is still a reason.
	for _, closer := range []string{"-->", "*/"} {
		reason = strings.TrimSpace(strings.TrimSuffix(reason, closer))
	}
	return reason != ""
}

// excerpt trims and bounds a line for the report. Bytes that are not printable
// text -- a binary file's content, a stray control character -- are shown as
// '.' so a finding in a blob cannot garble the terminal it is reported to.
func excerpt(line string) string {
	trimmed := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (unicode.IsControl(r) && r != '\t') {
			return '.'
		}
		return r
	}, strings.TrimSpace(line))
	if len(trimmed) <= excerptLimit {
		return trimmed
	}
	return trimmed[:excerptLimit] + " ..."
}

// Report writes the findings to w, each with its path, line, class and guidance,
// followed by the ways to resolve them. It never writes the matched text. It
// returns whether there were findings; with none it writes nothing. If the write
// fails it returns true and a *ReportError.
func Report(w io.Writer, findings []Finding) (bool, error) {
	if len(findings) == 0 {
		return false, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d lab value(s) in tracked files -- this tree ships publicly:\n\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "%s -- %s\n\n", f, f.Guidance)
	}
	b.WriteString("Replace the value, move it to CI/infra configuration, or -- if the value\n")
	b.WriteString("is the point (benchmark provenance, a captured log) -- waive the line with\n")
	b.WriteString("a `" + waiverPrefix + " <reason>` comment. See internal/labstrings for the full list.\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return true, &ReportError{Err: err}
	}
	return true, nil
}
