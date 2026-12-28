# Public releasability

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

go-truststrap ships publicly. Everything tracked in this repository is published: the Go module, the source archive and the browsable tree carry the same files. This page gives the rule that keeps the tree publishable, and the gate that checks it.

## The rule

### No tracked line names the private development environment

| Class | What it covers | Use instead |
|-------|----------------|-------------|
| `lab-address` | A private network address | An RFC 5737 documentation address: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| `lab-host` | A private host name | The role, not the machine: `ci-runner-01`, `truststrap.example.com` |
| `owner-path` | A path that exists only on a private machine | A repository-relative path, or `/var/lib`, `/srv`, `/home/agent` |

The values themselves are not in this repository. See [The patterns file](#the-patterns-file).

### No tracked file is internal-only

Some files do not belong in a public tree, whatever they contain. `DefaultForbidden` in `internal/labstrings/forbidden.go` lists them, each with its reason. It includes:

| Path | Why |
|------|-----|
| `CLAUDE.md`, `.claude/**`, `.serena/**` | Local tool configuration and working notes |
| `**/*.sh`, `**/*.bat`, `**/*.cmd` | This repository carries no shell scripts. Tooling is Go or a Makefile recipe |
| `sdk/*/build/**` | SDK build output. Test reports record the name of the machine that built them |
| `sdk/*/.gradle/**` | Gradle's per-checkout cache |

A file name cannot identify every shell script. `ShellScripts` therefore also reads the first line, up to 256 bytes, of each tracked regular file. It reports a `#!` line that names a shell, such as `sh`, `bash`, `dash`, `ksh` or `zsh`, directly or through `env`.

## The gate

`internal/labstrings` reads the list of tracked files from the git index, and their content from the working tree. A new file is checked only after `git add`. Two tests check the files:

| Test | Reports | Needs the patterns file |
|------|---------|-------------------------|
| `TestTheTrackedTreeIsPubliclyReleasable` | Each line that matches a pattern | Yes |
| `TestTheTrackedTreeCarriesNoForbiddenFile` | Each file that matches `DefaultForbidden`, starts with a shell's `#!` line, or is binary or oversize with no exemption. Also each exemption that no longer applies | No |

`make test` runs both, because it tests every package. `make check-releasability` runs the package alone:

```
make check-releasability
```

### The patterns file

The content patterns come from a file outside the repository. The environment variable `LABSTRINGS_PATTERNS` holds its path. The package reads the file once, when it starts.

**With `LABSTRINGS_PATTERNS` unset or empty, the content gate has no patterns and reports nothing.** A pass then says nothing about addresses, host names or paths. The forbidden-file checks still run.

Each line is a class, a tab and a regular expression in Go's RE2 syntax:

```
# comment
lab-host	(?i)\bexample-host-[0-9]{1,3}\b
```

- Blank lines and lines that start with `#` are skipped.
- A class starts with a lower-case letter, and has at most 32 lower-case letters, digits and hyphens. A class other than the three above gets general guidance in the report.
- The gate matches what the file lists, and nothing else. An expression ignores case only if it says so, for example with `(?i)`.
- An expression must have a bounded match length. The gate refuses the open-ended repeats `*`, `+` and `{n,}`, and an expression that can match more than 1042 bytes. Use a bounded repeat such as `{1,63}`.
- The path must be absolute. The file must be a regular file, not a symbolic link, and at most 1 MiB.

A file that breaks these rules fails the content gate. A bad line gives a `*PatternsFileError` with the file's path, the line number and the problem. The error does not quote the line.

In CI, the test job writes the patterns from a repository secret to a temporary file and removes it afterwards. An empty secret fails the job on a push to `main`. Otherwise, with an empty secret, the content gate runs without patterns.

### What a failure shows

A content finding gives the path, the line and the class:

```
path/to/file.go:12: [lab-host]
```

The report adds guidance for the class. It never prints the matched text or the pattern, because a CI log can be public. Open the file at that line to see the value.

A forbidden-file finding gives the path, the rule, the reason and the fix. The rule is the pattern that the path matches, `#!` and the shell's name, `unscannable` for a binary or oversize file, or `releasability-exempt.txt` for an exemption that no longer applies.

### What the gate reads

The scan is textual. It works on a tree that does not compile, and covers Markdown, YAML, Dockerfiles and Kotlin as well as Go.

These points describe the content scan. With no patterns, it opens no file.

- It reads each tracked regular file to its end, binary or not. It reads in bounded windows, so memory use does not grow with file size.
- It skips a file for which `DefaultAllowList` accepts every class in the patterns file.
- For a symbolic link, it scans the target path. It skips a submodule.
- A file that cannot be read fails the gate with a `*ReadError`.
- A file that is deleted from the working tree is skipped.

### Binary and oversize files

A pattern scan is weak evidence for a binary or very large file. `Unscannable` therefore reports each tracked regular file that has a NUL byte in its first 8 KiB, or is larger than 1 MiB. To accept one, list it in `releasability-exempt.txt` at the repository root:

```
# <repository-relative path> <one-line reason>
assets/example.png the project logo, a PNG with no metadata chunks
```

The path ends at the first white space, and blank lines and lines that start with `#` are skipped. So a path that contains white space or starts with `#` cannot be listed: rename the file first. An exemption does not turn off the content scan of the file.

The gate fails on an entry that has no reason, is listed twice, or names a file that is not tracked binary or oversize content. The file must exist. It has no entries today.

### Tests of the gate

`TestThePlantedViolationIsCaught`, `TestThePlantedForbiddenFileIsCaught` and `TestThePlantedShellScriptIsCaught` plant violations and check that the gate reports them.

## Accepting a line

**An inline waiver** is the first choice. Put it in the file's own comment syntax, on the line or on the line immediately above:

```markdown
Measured on <host> at 1,000 handshakes/s. <!-- lab-string-ok: measurement provenance -->
```

The reason is required. `lab-string-ok:` with nothing after it is not a waiver.

**An entry in `DefaultAllowList`** (`internal/labstrings/allowlist.go`) is the second choice. Use it for a whole tree, or for a file that cannot carry a comment. Each entry names the classes it accepts and the reason. An entry with no path, no class or no reason fails the gate, and so does an unknown class or a malformed path pattern.

A forbidden file has no waiver. Remove it from the index with `git rm --cached`. If you still need it locally, add it to `.gitignore`.

## Tooling without shell scripts

| Need | Use |
|------|-----|
| Install Trivy | `make install-trivy` |
| Install shellcheck | `make install-shellcheck` |
| Test the release-alpha recipe | `make test-release-alpha`, which tests `internal/releasealpha` |
| Upload a Gitea release | `go run ./internal/cmd/gitea-release`, from `internal/gitearelease` |
| Integration test fixtures | `test/integration/fixtures_test.go` |
| Test the Kotlin SDK | `make test-sdk-kotlin`, with Gradle 9 or later on the host |
| Init script | None. `truststrap serve` runs in the foreground under any supervisor. See [Hosts without systemd](../bootstrap-server/user.md#hosts-without-systemd) |
