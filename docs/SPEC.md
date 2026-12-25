# go-truststrap specification

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Purpose

go-truststrap is a Layer 0 library for PKI trust bootstrap: a new node obtains its first CA bundle before it has any CA trust.
It fetches the bundle over channels that are verifiable without that trust: DANE, Noise_NK (or the approved P-256 suite under FIPS) and SPKI-pinned TLS. Direct HTTPS and TOFU are explicit lower tiers.
Consumers serve bundles through the `BundleProvider` interface and fetch them through one client API (`AutoFetch`, `AutoBootstrapper`).
Its consumers are the go-xkms bootstrap subsystem, the `truststrap` CLI and the Kotlin client SDK.

## Boundaries

- Owns: the client bootstrap methods, the Noise and P-256 bootstrap transport and server, and the DANE, SPKI and Noise primitives they use.
- Owns: the `BundleProvider` seam through which a server hands out its CA bundle.
- Never: issues certificates, runs a CA or stores a CA's private keys; the bundle comes from the consumer.
- Never: falls back to TOFU unless the caller puts it in `MethodOrder` and supplies a `TOFUConfig`.
- Never: performs non-approved key agreement in a FIPS build; it fails with `ErrFIPSUnsupported`.
- Never: implements protected memory itself; locked-memory allocation comes from go-enclave.

## Features

| Feature | Status | Requirements | Detail |
|---------|--------|--------------|--------|
| auto-bootstrap | shipped | `AutoFetch` and `AutoBootstrapper` try the configured methods in order: DANE, Noise, SPKI, direct. A method with a nil config is skipped. The first success returns; if every method fails, an `AggregateError` returns. | [docs/auto-bootstrap/architecture.md](auto-bootstrap/architecture.md) |
| dane-bootstrap | shipped | The client resolves TLSA records and verifies the server's certificate chain against them before it accepts the bundle. The library also requires a CA certificate in the bundle to match a DANE-TA record. A resolver built with `RequireAD` refuses an answer without the DNSSEC AD flag; the default resolver does not set it. The CLI fetches with, generates, verifies and shows TLSA records. | [docs/dane/architecture.md](dane/architecture.md) |
| noise-bootstrap | shipped | The client fetches the bundle over `Noise_NK_25519_ChaChaPoly_SHA256` against a pinned responder static key. No PKI is needed beyond that key. | [docs/noise/architecture.md](noise/architecture.md) |
| noise-channel-binding | shipped | `noiseproto.Session.ChannelBinding()` returns the handshake hash, so a consumer can bind application data to one session. It fails with `ErrSessionNotReady` until the handshake completes. | none |
| approved-handshake | shipped | `TSBOOT1_P256_AESGCM_SHA256` uses only FIPS-approved primitives. Static private keys live in go-enclave protected memory. The client pins the responder's P-256 public key. | [docs/approved-handshake/architecture.md](approved-handshake/architecture.md) |
| suite-negotiation | shipped | The client commits to one suite per connection, and the server accepts or refuses it. By default the client offers Noise_NK if its key is pinned and X25519 is available, and the P-256 suite otherwise. A suite that is unavailable or not configured fails; nothing switches silently. | [docs/suite-negotiation/architecture.md](suite-negotiation/architecture.md) |
| fips-mode | shipped | A `-tags fips` build, or a run under `GODEBUG=fips140=only`, refuses the Noise suite with `ErrFIPSUnsupported`. The Noise method still bootstraps through the P-256 suite. `make test-fips` runs the unit tests in that mode. | [docs/fips/architecture.md](fips/architecture.md) |
| spki-bootstrap | shipped | The client fetches over TLS pinned to a SHA-256 SPKI hash. A pin mismatch is a hard error. | [docs/spki-pinning/architecture.md](spki-pinning/architecture.md) |
| direct-bootstrap | shipped | The client fetches over HTTPS verified by the system trust store. It is the last method in the default order. | [docs/direct-https/architecture.md](direct-https/architecture.md) |
| embedded-bootstrap | shipped | `EmbeddedBootstrapper` reads the bundle in-process from a `BundleProvider`. No network is used. | none |
| tofu-bootstrap | shipped | The first connection captures the server's SPKI pin and passes it to an optional `ConfirmFunc`; without one, the pin is accepted with a warning. Later connections verify strictly against the stored pin. Pins persist through the caller's `PinStore`; the library ships an in-memory one. TOFU is absent from the default method order and from the CLI. | none |
| bootstrap-server | shipped | The library server serves a CA bundle over the Noise suite, the P-256 suite or both, by the static keys it is given. `truststrap serve` runs it with a Noise key only. It limits connections and rate-limits per IP. It ships as a container image and a systemd unit. | [docs/bootstrap-server/user.md](bootstrap-server/user.md) |
| cli | shipped | The `truststrap` CLI exposes `fetch`, `dane`, `noise`, `spki`, `serve` and `version`. Configuration comes from flags. The `serve` listen address also comes from `TRUSTSTRAP_SERVE_LISTEN` or a config file. Output is PEM, DER or JSON. | [docs/cli/cli.md](cli/cli.md) |
| kotlin-sdk | in progress | The Kotlin/JVM client fetches a CA bundle from a bootstrap server. Its methods do not yet match the Go client. `make test-sdk-kotlin` builds and tests it. | none |
| go-enclave-key-api | shipped | The P-256 and Noise static keys use the go-enclave key and locked-memory API. A tagged release carries it. | none |
| signed-release-artifacts | future | Release artifacts are signed (#91, deferred). The release workflow already publishes checksums beside the binaries. | none |
| joiner-credential | planned | A joiner's CSR and credential travel through every bootstrap method (#78). | none |
| sbom | planned | Every release publishes a signed CycloneDX JSON SBOM for each artifact it ships, attached to the GitHub release (#126). Every PR checks the licences of all resolved dependencies against `docs/licence-allowlist`. A licence off the list fails the PR. | none |
| docs-match-main | planned | The SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today (#131). | none |

## Interfaces

- SDK: Go package `github.com/jeremyhahn/go-truststrap/pkg/truststrap` (`Bootstrapper`, `BundleProvider`, `AutoFetch`, `PinStore`), with the primitives in `pkg/dane`, `pkg/spkipin`, `pkg/noiseproto`, `pkg/noiseproto/bootstrap` and `pkg/p256proto`; see [docs/README.md](README.md). Kotlin client in `sdk/kotlin`.
- CLI: `truststrap` with `fetch`, `dane`, `noise`, `spki`, `serve` and `version`; see [docs/cli/cli.md](cli/cli.md).
- API: the bootstrap wire protocol over TCP, with the Noise_NK and `TSBOOT1_P256_AESGCM_SHA256` suites; see [docs/suite-negotiation/architecture.md](suite-negotiation/architecture.md).

## Release criteria

- Every feature row above that is not `future` is shipped, and the public API is stable.
- Every release artifact has a signed SBOM, and the licence check runs on every PR (#126).
- TLS is 1.3 only (#127).
