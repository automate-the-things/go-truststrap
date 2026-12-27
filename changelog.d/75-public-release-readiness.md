### Added

- **A public-releasability gate** (#75). `make test` and
  `make check-releasability` fail on a tracked file that must not be published:
  agent files, shell scripts, SDK build output and internal-only workflows. They
  also fail on a binary file (a NUL byte in its first 8 KiB) or a file over 1 MiB
  that `releasability-exempt.txt` does not list with a reason; the list is empty.
  With a patterns file named by `LABSTRINGS_PATTERNS`, they also fail on every
  tracked line that matches one of its patterns for private addresses, host names
  and paths. Without that file, no line is checked. The rules are in
  `docs/public-releasability/engineering.md`. Released in v0.6.0-alpha; the
  patterns file came later.

### Changed

- **The repository has no shell scripts** (#75). Released in v0.6.0-alpha.
  - `make install-trivy` and `make install-shellcheck` replace
    `scripts/install-trivy.sh` and `scripts/install-shellcheck.sh`. They install a
    pinned version and check its SHA-256 before they run it.
  - `make test-sdk-kotlin` replaces the Kotlin SDK's Gradle wrapper. It uses the
    Gradle on the host, version 9 or later.
  - The release publisher is a Go program, `internal/cmd/gitea-release`. It fails
    when it cannot look up an existing release (only HTTP 404 means that there is
    none) and when a response has no release id.
  - The integration tests make their certificates, Noise key and DNS zone in Go
    for each run, and no longer need openssl.

### Removed — BREAKING: SysV init script

- **The SysV init script `init/truststrap.rc` is no longer shipped** (#75). On a
  host without systemd, run `truststrap serve` under the host's own supervisor. It
  stays in the foreground and stops cleanly on SIGTERM.
  `docs/bootstrap-server/user.md` ("Hosts without systemd") shows how.

### Removed

- **Agent files and build output are no longer tracked** (#75): `CLAUDE.md`,
  `.claude/`, `.serena/`, `sdk/kotlin/build/` and `sdk/kotlin/.gradle/`.
