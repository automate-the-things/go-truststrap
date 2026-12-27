# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- **The licence is Apache-2.0** (#138). Version 0.7.1-alpha and earlier were
  released under the MIT licence.
- **CI installs its own tools at pinned versions** (#107): gosec v2.30.0,
  govulncheck v1.9.0 and actionlint v1.7.12. `make install-tools` installs gosec
  and govulncheck at `@latest`.

### Security

- **The public-releasability gate reads its patterns from a file outside the
  repository**, named by `LABSTRINGS_PATTERNS`. Without that variable, the gate
  checks for forbidden, binary and oversize files, but checks no line for private
  values.
- **The gate checks the patterns file before it reads it.** The path must be
  absolute and name a regular file, not a symlink, of at most 1 MiB. An error in
  the file is reported with its path and line number, without the line's text.
- **The gate no longer quotes what it finds.** A finding shows the path, the line
  number and the class. The matched text stays out of the report and the CI log.
- **The gate sees every match of up to 1042 bytes whole.** It refuses a pattern
  that can match more when it loads the patterns file.
- CI fails on a push to `main` when the `RELEASABILITY_PATTERNS` secret is empty.

## [0.7.1-alpha] - 2026-11-07

No changes. This tag names the same commit as v0.7.0-alpha, so the `VERSION`
file in it reads `0.7.0-alpha`.

## [0.7.0-alpha] - 2026-10-25

### Changed — BREAKING

- **go-enclave v0.8.0-alpha → v0.10.0-alpha** (#102). go-enclave's constructors
  now return interfaces, so every exported signature that took or returned a
  `*enclave.MemoryEnclave` takes or returns an `enclave.ByteAccess`:
  `p256proto.NewStaticKey`, `p256proto.EncodeStaticKey` and
  `p256proto.DecodeStaticKey`. Callers build the value with
  `enclave.NewMemorySized` (was `NewMemoryEnclaveSized`). The scalar is still
  frozen read-only, now through go-enclave's `Freezer` capability.

### Changed

- **Go 1.27.1 → 1.27.3** (#96, #102) in `go.mod`, the workflows and the
  `golang:` image bases. `golang.org/x/sys` moves from v0.48.0 to v0.49.0.
- **`make lint` lints the workflows** (#98). After golangci-lint it runs
  actionlint with `.github/actionlint.yaml`. It requires actionlint and
  shellcheck on PATH, because without shellcheck actionlint silently skips its
  SC* rules.
- The automerge workflow runs its sweep every 30 minutes instead of every 10, and
  a repository variable can replace its list of approvers.
- The pages under `docs/` carry a status banner and the date they were last
  verified (#92).

### Added

- `ROADMAP.md` (#97).

### Fixed

- **`make security` no longer passes vacuously** (#94). The `trivy` and
  `trivy-image` targets printed "skipping" and exited 0 when trivy was not on
  PATH; they now fail with an install hint (`make install-trivy`). `make vuln`
  discarded govulncheck's exit status and reported a pass on any failure; it now
  fails when govulncheck does.

## [0.6.0-alpha] - 2026-10-08

**Breaking API change:** truststrap now builds on go-enclave v0.8.0-alpha, and
that reaches consumers through the exported types that carry go-enclave's
`*enclave.MemoryEnclave`: `p256proto.NewStaticKey`, `p256proto.EncodeStaticKey`
and `p256proto.DecodeStaticKey` take and hand back enclave buffers, and
`noiseproto` key errors can wrap go-enclave's sentinel errors. In v0.8.0-alpha
`(*MemoryEnclave).Destroy` returns an error, `EqualTo` returns `(bool, error)`
(replacing `EqualToErr`), and `enclave.WipeAll` takes a context. Consumers
that pass enclaves to these functions must build against go-enclave v0.8.0-alpha.

### Added

- **A public-releasability gate** (#75). `internal/labstrings` reads the git
  index and fails `make test` on any tracked line naming private infrastructure
  (its subnet, hostnames, or home and NFS paths), and on any tracked file that
  must never be published: agent context and notes, shell scripts (by extension,
  and by a shell `#!` line for scripts with none), SDK build output, and
  internal-only workflows. Every tracked file is scanned to its end, binary and
  large files included, with bounded memory, and every pattern matches
  case-insensitively. A tracked binary file (a NUL byte in its first 8 KiB) or
  one over 1 MiB fails the gate unless `releasability-exempt.txt` lists it with
  a one-line reason; the list is empty today. `make check-releasability` runs it
  alone. Its tests plant violations of every kind and check that it fails. The
  rule, the waiver syntax and the allow-list are in
  `docs/public-releasability/engineering.md`.

### Changed

- **go-enclave v0.6.0-alpha → v0.8.0-alpha** (#88). `enclave.WipeAll` now takes
  a context, so the shutdown sweep in `cmd/truststrap` bounds its wait at two
  seconds. `(*MemoryEnclave).Destroy` returns an error: on a failure path the
  error is joined to the one being returned, a deferred release in
  `readStaticKeyFile`, `writeStaticKeyFile`, `DecodeStaticKey` and the p256proto
  transport constructor reports it, and the `StaticKey.Destroy` methods, which
  return nothing, leave it to the next `WipeAll`, which reports every corruption
  `Destroy` detected. Tests use `EqualTo`, which replaces `EqualToErr`.
- **CI tool pins moved to upstream latest** (#86). golangci-lint v2.13.2 →
  v2.14.0, shellcheck 0.10.0 → 0.11.0 (SHA-256 for x86_64 and aarch64 recomputed
  from the release assets), trivy 0.74.0 → 0.75.0 (`.trivy-version`; the
  installer verifies against upstream's published checksums file), actionlint
  note v1.7.7 → v1.7.12, and Go 1.27.0 → 1.27.1 in `go.mod`, the Dockerfiles,
  the workflows and the integration guide. govulncheck, gosec and staticcheck
  install at `@latest` and need no pin. `make install-tools` installs the pinned
  golangci-lint, shellcheck and trivy.
- **The repository carries no shell scripts** (#75). Each one was replaced by Go
  or a Makefile recipe with the same behaviour: `make install-trivy` and `make
  install-shellcheck` (pinned version, SHA-256 verified before anything runs,
  refusal on mismatch) replace `scripts/install-trivy.sh` and
  `scripts/install-shellcheck.sh`, and are what nightly.yml and ci.yml now call;
  the release-alpha recipe tests are a Go test, `internal/releasealpha`, whose
  fake signing wrapper is the test binary itself; the release publisher is
  `internal/gitearelease`, run by release.yml as `go run
  ./internal/cmd/gitea-release`; and the integration suite generates its PKI,
  Noise key and CoreDNS zone in Go (`test/integration/fixtures_test.go`) into a
  fresh temporary directory on every run, so openssl is no longer needed in its
  image. The two devcontainer hooks were referenced by nothing and are simply
  gone. The Kotlin SDK's Gradle wrapper (`gradlew`, `gradlew.bat` and its jar)
  is replaced by `make test-sdk-kotlin`, which builds with the host's Gradle and
  refuses one older than 9.
- The release publisher's failures are typed errors carrying their subject
  (`*NoNotesError` with the version, `*AssetsFailedError` with the counts,
  `*ChangelogError` with the path and the read failure); `errors.Is` against
  `ErrNoNotes` and `ErrAssetsFailed` still matches.
- **The release publisher is stricter than the script it replaces.** A failed
  lookup of an existing release is now an error rather than "no release yet"
  (only HTTP 404 means absent), and a response carrying no release id fails the
  run instead of continuing with an empty one.

### Removed — BREAKING: SysV init script

- **The SysV init script `init/truststrap.rc` is no longer shipped** (#75): it
  was a shell script. The systemd unit is unchanged. On a host without systemd,
  run `truststrap serve` under the host's own supervisor; it stays in the
  foreground and stops cleanly on SIGTERM, and `docs/bootstrap-server/user.md`
  ("Hosts without systemd") says how to configure it.

### Removed

- **Agent files and build output are no longer tracked** (#75). `CLAUDE.md`,
  `.claude/` and `.serena/` stay in local checkouts and are ignored, because
  every tracked file is published with the source. `sdk/kotlin/build/` and
  Gradle's cache `sdk/kotlin/.gradle/`, committed by accident, are untracked and
  ignored.

## [0.5.0-alpha] - 2026-10-07

**Breaking API change:** `p256proto` and `noiseproto` static keys are held in
go-enclave (`*enclave.MemoryEnclave`) instead of memguard, so
`p256proto.NewStaticKey`, `EncodeStaticKey` and `DecodeStaticKey` take enclave
buffers. Consumers that ban memguard can now persist a P-256 responder key. Wire
formats are unchanged.

### Added

- **`noiseproto.Session.ChannelBinding()` exposes the Noise handshake hash**
  (#22). The session captures the handshake hash `h` as the handshake completes
  -- before the handshake state is released -- and hands out a copy of it, so a
  consumer can bind an application-layer artefact (such as a device attestation
  signature) to the session it was produced on. Because `h` commits to the
  ephemeral keys as well as the static ones, the binding is unique per session
  rather than per key pair: two handshakes between the same two identities
  produce different values, which a derivation over the static keys alone cannot
  distinguish. The accessor refuses with `ErrSessionNotReady` until the
  handshake completes, rather than returning a partial hash committing to an
  unauthenticated peer. Purely additive: no existing path changes, and `h` is a
  digest over public transcript data, so retaining it neither discloses key
  material nor weakens the forward secrecy that clearing the handshake state
  provides.

- **`truststrap.NoiseConfig` can use the FIPS-approved P-256 suite** (#51).
  - `ServerP256StaticKey` is the server's uncompressed P-256 public key in hex.
  - `Suite` pins `truststrap.SuiteNoiseNK` or `truststrap.SuiteP256AESGCM`. The
    zero value selects Noise where X25519 is available and `ServerStaticKey` is
    set, and P-256 otherwise.
  - A malformed key, or a pinned suite without its key, is refused by
    `NewNoiseBootstrapper` with a `NoiseConfigError` that names the field and
    wraps `ErrInvalidConfig`.
  - If no configured suite is available, `FetchCABundle` fails before it connects,
    with a `NoiseFetchError` that wraps `ErrFetchFailed` and
    `bootstrap.ErrFIPSUnsupported`. A pinned suite is never replaced by another.

- **`NoiseBootstrapper.Close` ends a fetch in flight** (#51), while it dials, in
  the handshake or while it waits for the response. The fetch then fails with the
  new `truststrap.ErrClosed`, wrapped in `ErrFetchFailed`. Cancelling the context
  ends the fetch in the same way, with the context's error. When the interrupted
  step had failed, a `NoiseInterruptedError` also carries the transport's error.
  The bootstrapper can be used again after `Close`.

- **`bootstrap.Client.Close` ends a `Connect` or `GetCABundle` in flight** (#51)
  and is safe to call from any goroutine. The interrupted call returns the new
  `bootstrap.ErrClientClosed`. A closed client may `Connect` again.

- **Typed client errors in `pkg/noiseproto/bootstrap`** (#51). When `Connect` or
  `GetCABundle` fails at a stage of the exchange, the error is a `ClientError`
  with the stage, a sentinel and the cause. An error the server reports is a
  `ServerError` with its message. `ErrAlreadyConnected` and
  `ErrHandshakeIncomplete` are new sentinels. A suite refused before the dial,
  and `GetCABundle` without a connection, still return a sentinel error and no
  `ClientError`.

- **`make test-release-alpha` tests the release recipe** (#24) against throwaway
  repositories, with no network and no signing key. CI and `make ci-local` run it.

- **`truststrap serve` listen address is configurable by file, environment and
  flag** (#30, supersedes #26). The command now carries a viper surface --
  `SetEnvPrefix("TRUSTSTRAP")`, `SetEnvKeyReplacer(".", "_")`, `AutomaticEnv`,
  and an optional YAML file -- so the address comes from `serve.listen` in
  `truststrap.yaml`, `TRUSTSTRAP_SERVE_LISTEN`, or `--listen`, in that ascending
  precedence over the defaults layer. The defaults layer is
  `bootstrap.DefaultListenAddr` rather than a literal, and the flag applies only
  when `Flags().Changed("listen")` reports it was actually given. New `--config`
  flag names a file explicitly; without it, `truststrap.yaml` is searched for in
  `.`, `$HOME/.truststrap` and `/etc/truststrap`, and its absence is not an
  error. Sample: `configs/truststrap.yaml.example`.

### Changed — BREAKING

- **`pkg/p256proto` holds its keys in go-enclave instead of memguard** (#19).
  When locked memory runs out, the package now returns an error for that one
  handshake. memguard wiped every protected buffer in the process and panicked.

  **What changed in the API.**
  - `NewStaticKey`, `EncodeStaticKey` and `DecodeStaticKey` take an
    `*enclave.MemoryEnclave` where they took a `*memguard.LockedBuffer`.
  - `SetMaxConcurrentResponders`, `MaxConcurrentResponders`,
    `DefaultMaxConcurrentResponders` and `ErrResourceExhausted` are removed. The
    process's locked-memory budget replaces the cap on concurrent responders.
  - `ErrProtectedMemory` is new. It wraps go-enclave's own error, so `errors.Is`
    also matches `enclave.ErrBudgetExhausted`,
    `enclave.ErrLockedMemoryUnavailable` or `enclave.ErrEnclaveDestroyed`.

  **What changed in behaviour.**
  - The scalar of a `StaticKey` is frozen read-only, so a write through a slice
    kept too long faults instead of changing the key.
  - A responder whose static key was destroyed after `NewResponder` fails the
    handshake with `ErrProtectedMemory`.
  - A responder's key schedule is one locked region instead of two, which halves
    the locked memory it needs before the peer is authenticated.

  **Who sets the budget.** `RLIMIT_MEMLOCK` applies to the whole process, so this
  package never calls `enclave.SetAllocator` or `enclave.WipeAll`. Your program
  may call both. Without a call to `SetAllocator`, the budget is the discovered
  `RLIMIT_MEMLOCK`. The `truststrap` command uses three quarters of the limit, or
  64 MiB when there is no limit. When it exits, it wipes what is left and logs
  any memory corruption that go-enclave found.

- **`pkg/noiseproto` holds Noise static keys in go-enclave, and memguard is no
  longer a dependency** (#7). The private key is in locked memory, counted
  against the process's locked-memory budget and frozen read-only. When the
  budget is used up, the call returns `noiseproto.ErrProtectedMemory`, which
  wraps go-enclave's own error.

  **What changed in the API.**
  - `StaticKey` no longer embeds `noise.DHKey`, so it has no `Private` or `Public`
    field. Use `PublicBytes()` for a copy of the public key, and
    `WithDHKey(func(noise.DHKey) error) error` to use the key pair during one
    callback.
  - `SessionConfig.LocalStaticKey` and `bootstrap.ServerConfig.StaticKey` take a
    `*noiseproto.StaticKey` where they took a `*noise.DHKey`. `NewServer` refuses
    a destroyed key.
  - `Session.LocalStaticPrivateKey()` is removed.
  - `Session.Destroy()` is new. It releases a static key that the session
    generated, and never one that the caller supplied. Afterwards `InitHandshake`
    and `HandshakeMessage` return the new `ErrSessionDestroyed`, and `Encrypt`,
    `Decrypt` and `ChannelBinding` return `ErrSessionNotReady`.
  - `EncodeStaticKey` on a destroyed key returns `ErrProtectedMemory` instead of
    `ErrInvalidKeySize`.

  **What changed in behaviour.** `NewSession` generates a static key only for a
  role that needs one, so the client side of Noise_NK no longer creates one. If
  the server's key is destroyed while it runs, each Noise connection fails with an
  error that wraps `enclave.ErrEnclaveDestroyed`, and the server keeps running.

  **What remains.** Each X25519 operation still leaves one copy of the private key
  on the ordinary heap, made by `crypto/ecdh`. The
  [Noise engineering page](docs/noise/engineering.md) lists every secret of the
  Noise path and where it is held.

- **The facade's FIPS refusal is `bootstrap.ErrFIPSUnsupported`** (#51). Code that
  tests `errors.Is(err, noiseproto.ErrFIPSUnsupported)` on the result of
  `NoiseBootstrapper.FetchCABundle` must change. `ErrFetchFailed` still wraps the
  error. The [FIPS engineering page](docs/fips/engineering.md) lists which
  function returns which error.

### Changed

- **Noise is refused only where X25519 does not work** (#51). Client and server
  now try an X25519 key generation. They refuse Noise in a `-tags fips` build and
  under `GODEBUG=fips140=only`, and allow it under `GODEBUG=fips140=on`, where it
  was refused before.

- **Container builds can fetch modules that need git credentials** (#27). The
  `Dockerfile` and `test/integration/Dockerfile` read an optional BuildKit
  secret, `gomodauth`, for the `go mod download` step only. The credential does
  not reach a layer or the image metadata. Without the secret, the build uses the
  public module proxy.

- **`make release-alpha` takes the version and refuses an unsafe release** (#24).
  Run `make release-alpha VERSION=vX.Y.Z-alpha`; it no longer picks the next
  PATCH version itself. The recipe is in `make/release-alpha.mk`.
  - Before it creates the tag, it checks the form of the version, that the
    branch is `main`, that the tree is clean, that the remote resolves, that the
    tag exists neither locally nor on the remote, and that `CHANGELOG.md` has a
    section for the version.
  - The release commit and the annotated tag go through the signing wrapper named
    by `AGENT_GIT`, which is looked up on `PATH`.
  - It pushes the release commit and that one tag in one atomic push, and no
    other local tag. `RELEASE_REMOTE` names the remote and defaults to `dev`.
  - A `$(shell ...)` text in one of its inputs is not executed.

- **The Makefile's build version variable is `BUILD_VERSION`** (#24). `VERSION`
  is now only the argument of `make release-alpha`. The `VERSION` file and its
  format did not change.

- **Go 1.27.0 across every declaration** (#14). The `go` directive, both
  workflow `GO_VERSION` pins and all three `golang:` bases move together, so no
  declaration can build or test on a different toolchain than another;
  `release.yml` reads `go-version-file: go.mod` and follows with no edit. Every
  base is bound to the **patch** tag `golang:1.27.0-bookworm` — the root
  `Dockerfile` was the one floating `golang:1.26-bookworm` left, and a floating
  tag is an unpinned toolchain. `ci.yml`'s inline rationale for holding at 1.26
  is rewritten rather than left behind: the `cockroachdb/swiss` compile failure
  it recorded is fixed upstream at `v0.0.0-20260820225851-333444432258`, and
  this module never required swiss on any path. No dependency changed — `go mod
  tidy` is a no-op on both `go.mod` and `go.sum` — and `gofmt` from 1.27
  reformats nothing here. The integration guide now states the real floor (Go
  1.27+): a consumer on 1.26 cannot build a `go 1.27.0` module under
  `GOTOOLCHAIN=local`.

- **CI workflow updated, and `nightly.yml` added** (#39). What this changes for
  a pull request:

  - **Staged fail-fast**: `security`, `test` and `integration` now wait on
    `lint` + `build`, so a broken push reports in minutes. The gate
    distinguishes SKIP (an upstream stage failed) from FAIL and fails closed on
    both, so a blocked run can no longer read as a test failure.
  - **Tool installs are retried three times**, which is the fix for the
    intermittent `sum.golang.org` install failures tracked in #29/#35. `gosec`
    and `govulncheck` now triage their own exit codes: a signal death (128+N,
    e.g. an OOM kill) is reported as such instead of masquerading as a security
    or vulnerability finding.
  - **`actionlint` runs in the lint job** with a pinned, checksum-verified
    `shellcheck` (`scripts/install-shellcheck.sh`), so the workflow files are no
    longer the one thing in the repo no CI check reads and actionlint's `SC*`
    rules actually run. Ships with `.github/actionlint.yaml`.
  - **`fips` and `trivy` moved off the push path** into the new
    `.github/workflows/nightly.yml` (schedule + `workflow_dispatch`). The FIPS
    job still runs `-tags fips` under `GOFIPS140=latest GODEBUG=fips140=only`,
    exactly as `make test-fips` does; trivy is now installed from a pinned,
    checksum-verified release artifact (`scripts/install-trivy.sh`,
    `.trivy-version`) instead of `curl … | sh`, and `trivy-action` is pinned to
    a commit SHA rather than `@master`. `make install-trivy` runs the same
    script, so CI's scanner and a developer's cannot drift.
  - **Unchanged**: the containerised `integration` job (still in the required
    gate), the CLI build + binary verification in `build`, the `GOSEC_EXCLUDE`
    justifications, the coverage threshold and the test timeout.
  - **Triggers narrowed to `[main]`**: `develop` is not used, and nothing else
    in the repo referenced it.

### Fixed

- **A FIPS 140-only refusal of X25519 is no longer reported as an invalid key
  size** (#62). `noiseproto`'s `StaticKey` constructors wrapped every public-key
  derivation failure in `ErrInvalidKeySize` unless it was already
  `ErrFIPSUnsupported`, which only the `-tags fips` build produces. In the
  **untagged** build under `GODEBUG=fips140=only` the primitive is compiled in
  and the Go Cryptographic Module refuses it at run time instead, so
  `GenerateStaticKey`, `LoadStaticKey` and `DecodeStaticKey` returned `noise:
  invalid key size: crypto/ecdh: use of X25519 is not allowed in FIPS 140-only
  mode` — the leading clause, the one an operator acts on, sending them after a
  key-length bug that does not exist. Both configurations now report
  `ErrFIPSUnsupported`. For the runtime refusal the classifier consults
  `crypto/fips140.Enabled()` only after derivation has failed, and never matches
  the module's message. `Enabled()` alone does not mean X25519 is refused:
  `fips140=on` still permits it. Outside FIPS mode the classification is
  unchanged. Both classifications are the package's existing typed error naming
  the failing constructor, so `errors.Is` matches the sentinel **and** the
  module's own refusal. `ErrFIPSUnsupported`'s own text says "under FIPS" rather
  than "in FIPS build" now that a non-`fips` build can return it; the sentinel's
  identity, and every `errors.Is` against it, is unchanged.

- **Shell quoting in the workflows, newly caught by the armed `shellcheck`**
  (#39). `release.yml` now runs `sha256sum -- *` so an artifact named with a
  leading dash is hashed rather than parsed as an option (SC2035; `--` rather
  than `./*` keeps the published `SHA256SUMS.txt` format), and quotes
  `"$GITHUB_OUTPUT"` in the registry-resolution step (SC2086 ×2). The coverage
  gate in `ci.yml` quotes its command substitution (SC2046). All three are
  behaviour-preserving.

- **The architecture tree in `README.md` matches the repository** (#54). It no
  longer lists two removed files of `pkg/noiseproto/bootstrap`, and it lists
  `changelog.d/`.

## [0.4.0-alpha] - 2026-08-24

MINOR: adds a new capability — per-connection bootstrap suite negotiation wiring
the FIPS-approved P-256 handshake into the bootstrap Server/Client — and makes a
breaking change to the bootstrap wire (a two-byte suite header on every
connection). Pre-1.0, MINOR is where added API and behaviour changes live.
Closes #20.

### Added

- **Per-connection suite negotiation in `pkg/noiseproto/bootstrap`** (#20). The
  bootstrap Server/Client now speak either suite on one listener, selected per
  connection using p256proto's reserved wire bytes (`SuiteNoiseNK = 0x01`,
  `SuiteP256AESGCM = 0x02`): a client commits to one suite and drives that
  suite's handshake, and the server accepts or refuses. This wires the
  FIPS-approved `TSBOOT1_P256_AESGCM_SHA256` handshake (shipped as the protocol
  core in v0.3.0-alpha) into the bootstrap path, so a consumer gets a FIPS-clean
  bootstrap end to end. Design, wire format, downgrade analysis and key
  persistence: [suite negotiation](docs/suite-negotiation/architecture.md).

  - **Selection policy** (#15): non-FIPS defaults to Noise with P-256
    selectable; under a `-tags fips` build or `GODEBUG=fips140=only` the peer
    REQUIRES P-256 (0x02) and REFUSES Noise (0x01) with a typed
    `ErrFIPSUnsupported` **before any key agreement**.
  - **Downgrade resistance**: the suite byte is authenticated on both sides --
    folded into the p256 transcript, and set as the Noise prologue -- and a FIPS
    peer has a single reachable suite, so a MITM cannot force Noise onto a FIPS
    peer or silently downgrade a session.
  - **New API**: `ServerConfig.P256StaticKey`, `ClientConfig.ServerP256StaticKey`
    and `ClientConfig.Suite`; `bootstrap.SuiteNoiseNK`, `bootstrap.SuiteP256AESGCM`,
    `bootstrap.NoiseSuiteHeader`, `bootstrap.ErrUnsupportedSuite`,
    `bootstrap.ErrUnsupportedVersion`. `NewServer`/`NewClient` now accept a Noise
    key, a P-256 key, or both (at least one).
  - **`pkg/p256proto` static-key persistence**: `HexKeySize`, `EncodeStaticKey`,
    `DecodeStaticKey` (and `ErrBufferSize`), so a consumer persists and reloads the
    P-256 responder key the same way it does the Noise key. `StaticKey` now owns
    its scalar in a `memguard.LockedBuffer` (with a `Destroy` lifecycle), mirroring
    `noiseproto.StaticKey`; `GenerateStaticKey` draws straight into locked memory by
    rejection sampling, and `EncodeStaticKey`/`DecodeStaticKey` read/write only
    `*memguard.LockedBuffer` — the plaintext scalar never touches the Go heap in
    this package (the residual `crypto/ecdh` internal copy is tracked as #7/#19).

### Changed

- **BREAKING (wire)**: every bootstrap connection's first frame now carries a
  two-byte `version || suite` header (and the Noise suite binds it as the Noise
  prologue). This is incompatible with the v0.3.0-alpha bootstrap, which sent a
  bare Noise message 1. Both ends ship from this one module and bump together;
  the only in-repo caller is `truststrap serve`, and downstream consumers adopt
  the new tag on both ends. Released as a MINOR (new capability).

## [0.3.0-alpha] - 2026-08-24

MINOR rather than PATCH: this release adds a new exported package
(`pkg/p256proto`) and new exported API (`bootstrap.ErrShutdownIncomplete`,
`main.ErrServerStop`), and changes `bootstrap.Server` behaviour — the server is
now single-use and `Stop`'s `nil` return is a drain certificate. Pre-1.0, MINOR
is where added API and behaviour changes live.

### Added

- **`pkg/p256proto` — `TSBOOT1_P256_AESGCM_SHA256`, the FIPS-approved
  trust-bootstrap handshake** (#15). It gives the same properties as Noise_NK —
  anonymous initiator, responder authenticated by a static key the initiator
  already holds, forward secrecy from an ephemeral-ephemeral exchange — built
  entirely from primitives inside the Go Cryptographic Module boundary: P-256
  ECDH, AES-GCM, SHA-256 and HKDF. Design, wire format, key schedule and
  downgrade analysis: [approved handshake](docs/approved-handshake/architecture.md).

  It is deliberately **not** a Noise variant. Noise requires the AEAD nonce to
  be the message counter and to never travel on the wire (spec rev. 34 §5.1),
  and under `GODEBUG=fips140=only` the only approved AES-GCM construction Go
  exposes to third-party code is `cipher.NewGCMWithRandomNonce`, which refuses a
  caller-supplied nonce and prepends its own. No approved AEAD can drive a Noise
  cipher state, so the approved path had to be a separate protocol. #15
  supersedes #10.

  The same code runs in both build modes and produces byte-identical wire
  output: every primitive is ordinary `crypto/*`, not a FIPS-only entry point.
  There is no second implementation to keep in step.

  Key material is held in protected memory: chaining keys, AEAD keys and both
  transport keys live in `memguard` LockedBuffers, every ECDH and HKDF
  intermediate is wiped as it is consumed, `NewStaticKey` accepts a
  `*memguard.LockedBuffer` and nothing else, and the handshake's key schedule is
  destroyed on completion. Two residuals are documented rather than glossed:
  `crypto/ecdh`'s `PrivateKey` and `crypto/aes`'s round-key schedule keep their
  own heap copies and expose no API to lock or wipe them; avoiding them would
  mean leaving the Go Cryptographic Module and forfeiting the FIPS validation
  this suite exists to obtain.

  `Initiator` and `Responder` own locked pages from construction and expose an
  idempotent, nil-safe `Destroy` that callers must defer and that latches the
  handshake unusable, so every later call is refused with `ErrHandshakeState`
  rather than doing cryptographic work against released buffers; the schedule is also
  released on success and on every terminal failure. A server builds one
  responder per accepted connection before authenticating any of its input, so
  without that an unauthenticated peer could exhaust `RLIMIT_MEMLOCK` by
  connecting and sending forged tags.

  Errors are a typed `ProtocolError` carrying the operation, the classifying
  sentinel and the cause, with a multi-error `Unwrap` so `errors.Is` matches
  both. The package contains no `fmt.Errorf`.

  This package is the protocol core only. Wiring it into the bootstrap
  server/client, and the static-key persistence that needs, follow separately
  so that this change does not overlap the `Server` lifecycle rework in #13.

- **The `p256proto` `Transport` is one-shot per direction** (#17). A completed
  handshake yields a `Transport` that seals or opens exactly one record in each
  direction; a second use of a direction is refused with the typed
  `ErrTransportConsumed`. This matches the trust-bootstrap exchange, which
  carries a single request and a single response, and keeps the AEAD nonce
  discipline trivially sound without a message counter on the wire.

- **The responder admission cap is derived from `RLIMIT_MEMLOCK`** (#17). A
  responder locks a key schedule for unauthenticated message 1 input before its
  tag is checked, and `memguard` exhaustion purges every protected buffer in the
  process and panics. The pre-authentication schedule count is bounded by
  admission control whose ceiling is derived at init from the process's actual
  `RLIMIT_MEMLOCK` — a conservative fraction of the limit over a schedule's
  locked footprint, clamped to `[1, 256]` — so the bound holds on a low-memlock
  deployment where a fixed count would not. `SetMaxConcurrentResponders`
  overrides it. The residual (a limit below one schedule's own footprint; locked
  memory allocated elsewhere in the process) is closed by the pending go-enclave
  adoption (#7, #19).

### Changed

- **`bootstrap.Server` is now SINGLE-USE, and restart is removed** (#13).
  `Start` succeeds at most once; every later call returns
  `ErrServerAlreadyStarted`, including after a `Stop` that drained cleanly. A
  caller that needs to listen again builds a new `Server` — which is what the
  only non-test caller (`truststrap serve`) already did. Restart was the source
  of three defects: a reused rate limiter whose cleanup goroutine had already
  exited, a second run installed alongside the surviving workers of an
  incomplete shutdown, and a `Stop` racing the second `Start` being handed the
  first run's `nil`. A `Start` that fails to bind installs nothing and does not
  consume the Server, so a caller may still retry on another address.
- **`Server.Stop`'s error is now a safety certificate.** It returns
  `ErrShutdownIncomplete` when the drain deadline expires with handshake
  workers still running, where it previously returned `nil` on both paths. A
  `nil` return is now the only proof that every worker exited, and therefore
  the only condition under which material those workers read — notably the
  static key's protected pages — may be released. This is a behaviour change
  for anyone treating `nil` as success, which is why it rides a MINOR.
- `Server.Stop` is safe to call concurrently and repeatedly. The teardown runs
  once, but each caller waits under its **own** deadline rather than behind
  another caller's, so two concurrent callers may see different outcomes —
  each the honest answer to "did it drain within MY deadline?". What no caller
  can receive is a `nil` unbacked by a real drain. Once the drain completes,
  every later `Stop` reports it.
- The rate limiter is now built by `Start` rather than `NewServer`, so a
  `Server` that is never started no longer leaks a cleanup goroutine.
- `truststrap serve` wraps a shutdown failure in a new `ErrServerStop` rather
  than `ErrServerStart`; the two say different things about the static key.
- Go 1.26.7 in `go.mod` and both Dockerfiles, completing the bump `2e16def` made
  to CI alone. The integration container was building and testing on 1.26.6
  while CI ran 1.26.7.

### Added

- `bootstrap.ErrShutdownIncomplete` — the typed signal that `Stop`'s drain
  deadline expired while workers were still running. Callers key their
  retain-or-release decision on it, so it is part of the SDK contract.
- `main.ErrServerStop` in the `truststrap` CLI.

### Fixed

- **Releases now publish on hosts other than GitHub.** `release.yml` published
  through `softprops/action-gh-release`, which talks to the GitHub Releases API;
  the release host answered HTTP 405, so every tag in this repository's history
  produced a resolvable Go module and no Release object, binaries or checksums.
  The GitHub path is unchanged and a second path
  (`.github/scripts/gitea-release.sh`) publishes through `/api/v1`, taking the
  release body from this file's section for the tag. Re-running a release
  replaces its assets rather than duplicating them.
- **The release `docker` job no longer fails on registry auth.** It
  authenticated with the ephemeral Actions token, which carries repository
  scopes and no package scope, so it failed at login with `unauthorized` before
  ever building the image. Registry login and push are now GitHub-only. The
  image is still built and still gated on Trivy CRITICAL/HIGH **on both hosts**,
  so the security gate is unchanged; only publication is skipped, and the run
  summary says so rather than leaving it to be inferred from a green run.
- The release job's Trivy CLI install no longer resolves its version through
  the unauthenticated `api.github.com` endpoint, which rate-limits and fails
  closed. It uses the upstream install script, as `ci.yml` already did.

## [0.2.0-alpha] - 2026-08-18

MINOR rather than PATCH: this release adds exported API
(`noiseproto.ErrFIPSUnsupported`, `bootstrap.ErrFIPSUnsupported`) and changes
behaviour in `-tags fips` builds. Pre-1.0, MINOR is where added API and
behaviour changes live. Default (untagged) builds are unaffected.

### Removed in FIPS builds

A binary built with `-tags fips` **cannot use the Noise_NK bootstrap method.**
Every X25519 entry point returns `ErrFIPSUnsupported`. Specifically, a FIPS
build cannot:

- fetch a CA bundle over Noise_NK (`truststrap noise fetch`, and the
  `MethodNoise` path of `AutoBootstrapper`);
- run a Noise_NK bootstrap server (`truststrap serve`, `bootstrap.Server`);
- generate, load or inspect a Noise Curve25519 static identity key
  (`truststrap noise generate` / `noise show`, `noiseproto.GenerateStaticKey`,
  `LoadStaticKey`, `DecodeStaticKey`).

**Use DANE or SPKI pinning instead.** Both are FIPS-clean and both remain fully
available in a FIPS build, as do Direct HTTPS, TOFU and the Embedded
bootstrapper:

- **DANE/TLSA** (`MethodDANE`, `truststrap dane fetch`) is the strongest
  verification this library offers and is the first entry in
  `DefaultMethodOrder`. Prefer it.
- **SPKI pinning** (`MethodSPKI`, `truststrap spki fetch`) where DNSSEC is not
  available; it needs only the server's SHA-256 SPKI pin out of band, which is
  the same distribution problem the Noise static key solved.

`AutoBootstrapper` degrades rather than failing: a configuration listing Noise
alongside other methods records an `AttemptError` against `MethodNoise` and
continues to the next method in the order. Only a deployment where Noise_NK was
the *sole* configured method loses the ability to bootstrap, and it must move to
DANE or an SPKI pin before it can run a FIPS build.

Why this is an exclusion rather than a fix: Noise_NK speaks
`Noise_NK_25519_ChaChaPoly_SHA256`. The Noise Protocol Framework (Rev. 34 §8)
names the DH function in the protocol identifier and §5.3 hashes it into the
handshake transcript, and `flynn/noise` v1.1.0 exports exactly one `DHFunc`, so
X25519 cannot be substituted without defining a different, non-interoperable
protocol. SP 800-56A Rev. 3 does not approve it. See [FIPS 140-3 mode](docs/fips/architecture.md).

Restoring the capability on an approved P-256 DH is tracked as issue #10.

### Added
- `noiseproto.ErrFIPSUnsupported` and `bootstrap.ErrFIPSUnsupported`, returned
  by the X25519 paths in FIPS builds.
- A FIPS page recording the Noise_NK FIPS exemption and its citations.
- `make test-fips`, mirroring the CI FIPS job.
- `validate` job in the release workflow: a tag whose `VERSION` file or
  CHANGELOG heading does not match is now rejected before anything publishes.

### Changed
- The CI FIPS gate runs `GODEBUG=fips140=only` with `-tags fips` instead of
  `fips140=on` untagged. `on` loads the Go Cryptographic Module but still
  permits non-approved algorithms, so the gate could report green while a
  regulated path used prohibited cryptography. A `go vet -tags fips` step was
  added because the lint and security jobs run untagged and would otherwise
  never see the tagged files.

### Fixed
- `VERSION` and this file now track the tags. `VERSION` had read `0.1.2-alpha`
  since v0.1.2-alpha while v0.1.3-alpha and v0.1.4-alpha were released, so a
  binary built from either tag reported `0.1.2-alpha` through
  `-X main.version`. The 0.1.1 through 0.1.4 sections below were backfilled in
  the same pass.

## [0.1.4-alpha] - 2026-08-18

### Security
- Noise static private keys are held in a memguard `LockedBuffer`: guard-paged,
  swap-locked, canary-checked memory outside the Go heap, wiped on
  `StaticKey.Destroy`.
- Private key material no longer passes through an immutable Go string on the
  load, generate, or CLI key-file path, so every copy can be wiped.
- The CLI replaces a key file atomically -- written `0600` to a temporary file
  in the same directory, synced, then renamed -- so a failed or interrupted
  rewrite can no longer destroy the server's existing static identity, and an
  existing permissive file no longer keeps its mode.

### Changed
- **BREAKING.** `noiseproto.GenerateStaticKey`, `LoadStaticKey` and
  `DecodeStaticKey` return `*noiseproto.StaticKey`, which embeds `noise.DHKey`
  and must be released with `Destroy`. Pass `&key.DHKey` where a
  `*noise.DHKey` is required.
- **BREAKING.** `noiseproto.DecodeStaticKey` takes hex bytes instead of a
  string, and `EncodeStaticKey` writes hex into a caller-supplied buffer
  instead of returning a string.

### Added
- `github.com/awnumar/memguard` v0.23.0 as a direct dependency, for protected
  memory, and `ErrInvalidBufferSize` for an undersized hex destination.

## [0.1.3-alpha] - 2026-08-17

### Changed
- **BREAKING.** Six exported error types were renamed to satisfy `errname`
  (type names ending in `Error`, not beginning with `Err`):
  `ErrPinNotFound` to `PinNotFoundError`, `ErrNilPin` to `NilPinError`,
  `ErrInvalidPin` to `InvalidPinError`, `ErrTOFURejected` to
  `TOFURejectedError`, `ErrTOFUCaptureFailed` to `TOFUCaptureFailedError`,
  and `ErrTOFUPinStoreRequired` to `TOFUPinStoreRequiredError`.

  **Versioning note:** a breaking change pre-1.0 belongs in a MINOR bump, so
  this should have been v0.2.0-alpha rather than v0.1.3-alpha. The tag is
  immutable and is left as published; it is noted here so the history is not
  silently wrong.
- CI gains a security suite (gosec, govulncheck, `go mod verify`, Trivy), and
  the FIPS 140-3 build-and-test gate.
- Toolchain moved to go 1.26.6 for the stdlib fixes in GO-2026-6218 and
  GO-2026-6090; `golang.org/x/net` to v0.57.0 for CVE-2026-46600.
- `errorlint` and `goconst` findings resolved alongside the `errname` rename.

### Added
- Containerised integration suite wired into the CI gate.
- `release-alpha` and `deps-latest` Makefile targets.
- Automated pull request review and task workflows; `.dockerignore`;
  `workflow_dispatch` trigger.
- `GOWORK=off` exported in CI, so builds are immune to stray `go.work` files.

## [0.1.2-alpha] - 2026-08-13

### Changed
- Cross-repo Go dependencies resolve as tagged modules rather than through
  filesystem paths.

## [0.1.1-alpha] - 2026-02-19

### Added
- `BundlePath` field on the DANE, SPKI and Direct bootstrapper configs, for
  overriding the default `/v1/ca/bootstrap` endpoint.
- Kotlin SDK under `sdk/kotlin`.

### Changed
- Renamed all `go-keychain` references to `go-xkms` across code, docs and
  comments.
- README rewritten around AutoFetch-first examples, with Docker instructions
  and a streamlined architecture overview.

## [0.1.0-alpha] - 2026-02-06

### Added
- Initial extraction from go-xkms bootstrap subsystem
- DANE/TLSA bootstrapper with DNSSEC validation
- Noise_NK bootstrapper for pre-shared key based trust
- SPKI-pinned TLS bootstrapper
- Direct HTTPS bootstrapper (system trust store fallback)
- Embedded bootstrapper for in-process use
- AutoBootstrapper with configurable method priority
- CLI tool (`truststrap`) with fetch, dane, noise, spki subcommands
- `dane/` package: RFC 6698 TLSA record generation, lookup, verification
- `noiseproto/` package: Noise protocol session management
- `noiseproto/bootstrap/` package: Noise_NK bootstrap server/client
- `spkipin/` package: SPKI pin computation and verification
