// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package labstrings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// repoRoot walks up from the test's working directory to the module root. The
// gate scans the whole repository, so it has to find it the same way from any
// package directory `go test` happens to start in.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod above %s", dir)
		}
		dir = parent
	}
}

// TestTheTrackedTreeIsPubliclyReleasable is the check of the gate that reads the
// tracked files line by line. `make test` runs it with every other test. It fails
// with a report of the lines that match a pattern of the file PatternsEnv names;
// with no such file there are no patterns, and it finds nothing.
func TestTheTrackedTreeIsPubliclyReleasable(t *testing.T) {
	root := repoRoot(t)
	findings, err := ScanRepo(root)
	if err != nil {
		t.Fatalf("scanning %s: %v", root, err)
	}
	var report strings.Builder
	dirty, reportErr := Report(&report, findings)
	if reportErr != nil {
		t.Fatalf("writing the report: %v", reportErr)
	}
	if dirty {
		t.Fatalf("this tree cannot be published as it stands:\n\n%s", report.String())
	}
}

// TestTheTrackedTreeCarriesNoForbiddenFile is the other half of the gate, which
// checks file by file: names that must not be tracked, shell scripts whatever
// their name, and binary or oversize files with no entry in ExemptFile.
func TestTheTrackedTreeCarriesNoForbiddenFile(t *testing.T) {
	root := repoRoot(t)
	files, err := TrackedFiles(root)
	if err != nil {
		t.Fatalf("listing %s: %v", root, err)
	}
	findings, err := ForbiddenFiles(files, DefaultForbidden)
	if err != nil {
		t.Fatalf("ForbiddenFiles: %v", err)
	}
	scripts, err := ShellScripts(root, files)
	if err != nil {
		t.Fatalf("ShellScripts: %v", err)
	}
	findings = append(findings, scripts...)
	exempt, err := LoadExemptions(root)
	if err != nil {
		t.Fatalf("LoadExemptions: %v", err)
	}
	unscannable, err := Unscannable(root, files, exempt)
	if err != nil {
		t.Fatalf("Unscannable: %v", err)
	}
	findings = append(findings, unscannable...)
	if len(findings) != 0 {
		var b strings.Builder
		for _, f := range findings {
			b.WriteString(f.String())
			b.WriteString("\n")
		}
		t.Fatalf("%d forbidden-file finding(s) -- fix each one as its line says:\n\n%s", len(findings), b.String())
	}
}

// TestThePlantedViolationIsCaught proves the gate above can fail. A gate nobody
// has seen fail is indistinguishable from a gate that does not run: this writes
// a value of each class this package names into a temporary tree and asserts that
// all three come back and that the report names each file. It then asserts that a
// hostname with a waiver on its line is accepted.
func TestThePlantedViolationIsCaught(t *testing.T) {
	useTestPatterns(t)
	planted := map[string]string{
		"cmd/truststrap/help.go": "const help = \"--server https://198.51.100.51:8443\"\n",
		"docs/guide.md":          "Deploy it on gpu-01, then check " + ownerPathFixture + "/sources.\n",
		"README.md":              "The agent on bench-4 serves the bundle.\n",
	}
	root, files := writeTree(t, planted)

	findings, err := Scan(root, files, DefaultAllowList)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	byClass := map[Class]int{}
	for _, f := range findings {
		byClass[f.Class]++
	}
	for _, want := range []Class{ClassLabAddress, ClassLabHost, ClassOwnerPath} {
		if byClass[want] == 0 {
			t.Errorf("no %s finding in %v", want, findings)
		}
	}

	var report strings.Builder
	dirty, err := Report(&report, findings)
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if !dirty {
		t.Fatal("Report says a tree with three planted violations is clean")
	}
	for name := range planted {
		if !strings.Contains(report.String(), name) {
			t.Errorf("report does not name %s:\n%s", name, report.String())
		}
	}

	// A value waived in place is accepted -- which is what makes the gate
	// usable for the cases where the value is the point.
	waived := map[string]string{
		"docs/guide.md": "Deploy it on gpu-01 <!-- lab-string-ok: measurement provenance -->\n",
	}
	waivedRoot, waivedFiles := writeTree(t, waived)
	rest, err := Scan(waivedRoot, waivedFiles, DefaultAllowList)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("a waived line was still reported: %v", rest)
	}
}

// TestThePlantedForbiddenFileIsCaught proves the check of file names can fail,
// with at least one name for each rule in DefaultForbidden. Names that no rule
// covers, some of them close to a forbidden one, must not be reported.
func TestThePlantedForbiddenFileIsCaught(t *testing.T) {
	planted := []string{
		"CLAUDE.md",
		".claude/settings.json",
		".serena/memories/project_overview.md",
		".devcontainer/scripts/post-create.sh",
		"test/integration/testdata/gen.sh",
		"sdk/kotlin/build/test-results/test/TEST-x.xml",
		".github/workflows/task-worker.yml",
		"sdk/kotlin/gradlew.bat",
		"sdk/kotlin/.gradle/9.1.0/gc.properties",
		"tools/build.cmd",
	}
	clean := []string{
		"README.md",
		"docs/CLAUDE.md.example",
		"sdk/kotlin/build.gradle.kts",
		"sdk/kotlin/src/main/kotlin/build/Thing.kt",
		".github/workflows/ci.yml",
		"Makefile",
	}
	findings, err := ForbiddenFiles(append(append([]string{}, planted...), clean...), DefaultForbidden)
	if err != nil {
		t.Fatalf("ForbiddenFiles: %v", err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		got[f.Path] = true
		if f.Reason == "" || !strings.Contains(f.String(), f.Path) {
			t.Errorf("finding does not explain itself: %q", f.String())
		}
	}
	for _, name := range planted {
		if !got[name] {
			t.Errorf("forbidden file %s was not reported", name)
		}
	}
	for _, name := range clean {
		if got[name] {
			t.Errorf("clean file %s was reported", name)
		}
	}
}

// TestForbiddenFinding_NamesTheFixForItsKind pins the text of each kind of finding
// of the check by file. Only a file that must not be tracked at all is told to
// untrack it and nothing else: a binary or oversize file can also be exempted, and
// a stale exemption is a line to remove, not a file.
func TestForbiddenFinding_NamesTheFixForItsKind(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"notes/draft.tmp":   "text\n",
		"tools/run":         "#!/bin/sh\n",
		"assets/blob.bin":   "\x00",
		"captures/huge.log": strings.Repeat("x", MaxTextSize+1),
	})
	named, err := ForbiddenFiles(files, []ForbiddenRule{{Path: "**/*.tmp", Reason: "drafts stay local"}})
	if err != nil {
		t.Fatalf("ForbiddenFiles: %v", err)
	}
	scripts, err := ShellScripts(root, files)
	if err != nil {
		t.Fatalf("ShellScripts: %v", err)
	}
	unscannable, err := Unscannable(root, files, []Exemption{{Path: "gone.bin", Reason: "removed"}})
	if err != nil {
		t.Fatalf("Unscannable: %v", err)
	}
	got := map[string]string{}
	for _, f := range append(append(named, scripts...), unscannable...) {
		got[f.Path] = f.String()
	}

	const (
		untrack = "remove it from the index with `git rm --cached`, and add it to .gitignore if you still need it locally"
		exempt  = "remove it from the index with `git rm --cached`, or, to publish it, list it with a one-line reason in releasability-exempt.txt"
	)
	want := map[string]string{
		"notes/draft.tmp": `notes/draft.tmp: [forbidden-file] rule "**/*.tmp" -- drafts stay local. Fix: ` + untrack,
		"tools/run": `tools/run: [forbidden-file] rule "#!sh" -- this repository carries no shell scripts, ` +
			`whatever their name: write the tool in Go, or as a Makefile recipe. Fix: ` + untrack,
		"assets/blob.bin": `assets/blob.bin: [forbidden-file] rule "unscannable" -- binary (NUL byte in the first 8 KiB), ` +
			`so the gate cannot vouch for it as text. Fix: ` + exempt,
		"captures/huge.log": `captures/huge.log: [forbidden-file] rule "unscannable" -- larger than 1048576 bytes, ` +
			`so the gate cannot vouch for it as text. Fix: ` + exempt,
		"gone.bin": `gone.bin: [forbidden-file] rule "releasability-exempt.txt" -- the exemption names no binary or ` +
			`oversize file that is tracked and in the work tree. Fix: remove its line from releasability-exempt.txt`,
	}
	if len(got) != len(want) {
		t.Errorf("got findings for %d paths, want %d: %v", len(got), len(want), got)
	}
	for name, text := range want {
		if got[name] != text {
			t.Errorf("finding for %s:\n got %s\nwant %s", name, got[name], text)
		}
	}
}

// TestForbiddenFiles_RefusesAnUnusableRule keeps the forbidden list honest the
// same way ValidateAllowList keeps the allow-list honest. The error names the
// forbidden-file list, so the reader does not look for the entry in the allow-list.
func TestForbiddenFiles_RefusesAnUnusableRule(t *testing.T) {
	cases := map[string]struct {
		rule ForbiddenRule
		want string
	}{
		"no path": {
			rule: ForbiddenRule{Reason: "because"},
			want: "labstrings: forbidden-file list entry 1 (): no path pattern",
		},
		"no reason": {
			rule: ForbiddenRule{Path: "**/*.sh"},
			want: "labstrings: forbidden-file list entry 1 (**/*.sh): no reason given",
		},
		"malformed pattern": {
			rule: ForbiddenRule{Path: "sdk/[a-/build/**", Reason: "because"},
			want: "labstrings: forbidden-file list entry 1 (sdk/[a-/build/**): malformed path pattern: syntax error in pattern",
		},
	}
	usable := ForbiddenRule{Path: "*.log", Reason: "because"}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ForbiddenFiles([]string{"x"}, []ForbiddenRule{usable, tc.rule})
			var ruleErr *AllowRuleError
			if !errors.As(err, &ruleErr) {
				t.Fatalf("err = %v, want *AllowRuleError", err)
			}
			if err.Error() != tc.want {
				t.Errorf("error = %q, want %q", err, tc.want)
			}
		})
	}
}

// TestTheGateCatchesALabValueInEachKindOfFile plants an address, a hostname or a
// home path in the kinds of file that tend to carry one: a CI workflow, a linter
// configuration, a script's usage text and agent configuration. Each must be
// reported with its class under DefaultAllowList. The patterns are the neutral
// ones of testPatternsFile, so this checks the scan and the allow-list, not the
// patterns file in use.
func TestTheGateCatchesALabValueInEachKindOfFile(t *testing.T) {
	useTestPatterns(t)
	cases := []struct {
		name    string
		file    string
		content string
		want    Class
	}{
		{
			name:    "the runner image registry in the CI workflow",
			file:    ".github/workflows/ci.yml",
			content: "      # (198.51.100.91:8443/example/ci-runner:latest),\n",
			want:    ClassLabAddress,
		},
		{
			name:    "the runner host in a CI workflow comment",
			file:    ".github/workflows/ci.yml",
			content: "    # --memory=16g on gpu-01, `nproc` still reports 24\n",
			want:    ClassLabHost,
		},
		{
			name:    "a runner name in the actionlint configuration",
			file:    ".github/actionlint.yaml",
			content: "# Gitea runner `gpu-01-code-review` (id 48)\n",
			want:    ClassLabHost,
		},
		{
			name:    "the forge address in a release helper's usage text",
			file:    ".github/scripts/gitea-release.sh",
			content: "#   GITHUB_SERVER_URL   the Gitea instance, e.g. http://198.51.100.91:8080\n",
			want:    ClassLabAddress,
		},
		{
			name:    "the handbook clone URL in agent context",
			file:    "CLAUDE.md",
			content: "`git clone http://198.51.100.91:8080/example/handbook ../handbook`.\n",
			want:    ClassLabAddress,
		},
		{
			name:    "an owner checkout path in agent configuration",
			file:    ".claude/agents/go-truststrap.md",
			content: "  `" + ownerPathFixture + "/sources/example/project/` (also\n",
			want:    ClassOwnerPath,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, files := writeTree(t, map[string]string{tc.file: tc.content})
			findings, err := Scan(root, files, DefaultAllowList)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			for _, f := range findings {
				if f.Class == tc.want {
					return
				}
			}
			t.Fatalf("no %s finding for %s: %v", tc.want, tc.file, findings)
		})
	}
}

// TestThePlantedShellScriptIsCaught proves the check of the `#!` line can fail,
// on scripts that the name rules miss because none has a shell extension. Files
// whose first line names no shell, a symlink to a script and a listed file that
// is absent must not be reported.
func TestThePlantedShellScriptIsCaught(t *testing.T) {
	planted := map[string]string{
		"init/truststrap.rc": "#!/bin/sh\n# SysV init script\n",
		"sdk/kotlin/gradlew": "#!/bin/sh\n\n# Gradle start up script\n",
		"tools/env-bash":     "#!/usr/bin/env bash\nset -e\n",
		"tools/env-split":    "#!/usr/bin/env -S LC_ALL=C zsh -e\n",
		"tools/spaced":       "#! /usr/local/bin/dash\n",
		"tools/no-newline":   "#!/bin/ksh",
	}
	clean := map[string]string{
		"README.md":           "A script starts with `#!/bin/sh`.\n",
		"tools/python":        "#!/usr/bin/env python3\nprint()\n",
		"tools/env-only":      "#!/usr/bin/env\n",
		"tools/empty-shebang": "#!\n",
		"main.go":             "package main\n",
		"docs/second-line.md": "text\n#!/bin/sh\n",
	}
	all := map[string]string{}
	for k, v := range planted {
		all[k] = v
	}
	for k, v := range clean {
		all[k] = v
	}
	root, files := writeTree(t, all)
	// A listed file absent from the work tree is skipped, as Scan skips it.
	files = append(files, "deleted-but-listed")
	if err := os.Symlink("truststrap.rc", filepath.Join(root, "init", "link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	files = append(files, "init/link")

	findings, err := ShellScripts(root, files)
	if err != nil {
		t.Fatalf("ShellScripts: %v", err)
	}
	got := map[string]ForbiddenFinding{}
	for _, f := range findings {
		got[f.Path] = f
	}
	for name := range planted {
		f, ok := got[name]
		if !ok {
			t.Errorf("shell script %s was not reported", name)
			continue
		}
		if !strings.HasPrefix(f.Rule, "#!") || f.Reason == "" || !strings.Contains(f.String(), name) {
			t.Errorf("finding does not explain itself: %q", f.String())
		}
	}
	if len(findings) != len(planted) {
		t.Errorf("got %d findings, want %d: %v", len(findings), len(planted), findings)
	}
}

// TestShellScripts_AnUnreadableFileIsATypedError keeps a gate that could not
// look from passing as a gate that looked and found nothing. The failure is a
// tracked path whose parent is a regular file: stat reports ENOTDIR, which is
// not "absent", for every user including root, so the case needs no guard.
func TestShellScripts_AnUnreadableFileIsATypedError(t *testing.T) {
	root, _ := writeTree(t, map[string]string{"blocker": "not a directory\n"})
	_, err := ShellScripts(root, []string{"blocker/inner"})
	want := filepath.Join(root, "blocker", "inner")
	var readErr *ReadError
	if !errors.As(err, &readErr) {
		t.Fatalf("err = %#v, want *ReadError", err)
	}
	if readErr.Path != want {
		t.Errorf("ReadError.Path = %q, want %q", readErr.Path, want)
	}
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("cause %v is not ENOTDIR", errors.Unwrap(err))
	}
}
