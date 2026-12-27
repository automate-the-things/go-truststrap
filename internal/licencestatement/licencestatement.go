// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package licencestatement keeps every tracked file's statement of the
// project's licence the same (#126). The test in this package runs Check over
// the tracked tree, so a file that arrives under another licence fails
// `make test` and the CI Gate.
package licencestatement

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Project is the SPDX identifier of the licence this project is under.
const Project = "Apache-2.0"

// statement matches a line that states a file's licence: the SPDX tag, alone or
// first in a comment. Prose and code that mention the tag later in a line do
// not state one.
var statement = regexp.MustCompile(`^\s*(?://|#|/\*|\*|<!--|--|;)?\s*SPDX-License-Identifier:(.*)$`)

// Finding is one line that states a licence other than Project.
type Finding struct {
	// Path is the file, relative to the root and slash-separated.
	Path string

	// Line is the 1-based line number.
	Line int

	// Licence is the expression the line states, or empty when it states none.
	Licence string
}

func (f Finding) String() string {
	return f.Path + ":" + strconv.Itoa(f.Line) + ": states licence " + strconv.Quote(f.Licence) + ", and the project's is " + Project
}

// Check reads each of files, given relative to root, and returns every line
// that states a licence other than Project. A file with no such line is not
// reported. A file that is tracked and deleted from the working tree is
// skipped, and so is anything that is not a regular file. A file that cannot be
// read is a *ReadError.
func Check(root string, files []string) ([]Finding, error) {
	var findings []Finding
	for _, name := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, &ReadError{Path: path, Err: err}
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 -- the path is a tracked file under the root
		if err != nil {
			return nil, &ReadError{Path: path, Err: err}
		}
		findings = append(findings, scan(name, string(data))...)
	}
	return findings, nil
}

func scan(name, content string) []Finding {
	var findings []Finding
	for i, line := range strings.Split(content, "\n") {
		m := statement.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		licence := strings.TrimSpace(m[1])
		for _, end := range []string{"*/", "-->"} {
			licence = strings.TrimSpace(strings.TrimSuffix(licence, end))
		}
		if licence != Project {
			findings = append(findings, Finding{Path: name, Line: i + 1, Licence: licence})
		}
	}
	return findings
}
