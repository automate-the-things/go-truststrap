# go-truststrap roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-12-27
> Changes are proposed by docs-only PR. Features and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Mission

Layer 0 library for PKI trust bootstrap: a new node obtains its first CA bundle safely.
Methods: DANE, SPKI-pinned TLS, direct HTTPS and embedded, with TOFU as an explicit opt-in.
Consumers serve bundles through the `BundleProvider` interface and fetch them through one client API.

## Milestones

- [Dev complete](../../milestone/1) — target kind RC — no projected date

## Complete

- **direct-bootstrap** — fetch over HTTPS verified by the system trust store — [v0.7.1-alpha](../../tree/v0.7.1-alpha) — done
- **embedded-bootstrap** — the bundle in-process, with no network — [v0.7.1-alpha](../../tree/v0.7.1-alpha) — done
- **tofu-bootstrap** — trust on first use, opt-in, strict afterwards — [v0.7.1-alpha](../../tree/v0.7.1-alpha) — done
- **exported-authenticator** — RFC 9261 in Go and Kotlin on shared vectors — [#139](../../issues/139) — done

## Now

- **spki-bootstrap** — the two-sided form and the TLS exporter — [#137](../../issues/137) — in review
- **spki-bootstrap** — the pin's hash is a setting — [#144](../../issues/144) — in progress
- **bootstrap-server** — the server on TLS 1.3, and `truststrap serve` on it — [#143](../../issues/143) — in review
- **auto-bootstrap** — the method order is DANE, SPKI, direct — [#137](../../issues/137) — in review
- **fips-mode** — every method runs under `fips140=only` with one code path — [#137](../../issues/137) — in review
- **go-enclave-key-api** — the TLS key of `truststrap serve` in locked memory — [#137](../../issues/137) — in review
- **cli** — the command set without `noise` — [#137](../../issues/137) — in review
- **dane-bootstrap** — only an answer the library's own resolver validated is accepted — [#142](../../issues/142) — in review
- **docs-match-main** — every document describes what main does today — [#131](../../issues/131) — in progress

## Next

- **kotlin-sdk** — the client's scope in the release candidate — [#146](../../issues/146) — blocked by the work above

## Later

- **validating-resolver** — the DNSSEC-validating resolver in Go — [#142](../../issues/142) — in review
- **validating-resolver** — the same resolver in Kotlin — [#145](../../issues/145) — blocked by [#142](../../issues/142)
- **tls13-only** — TLS 1.3 on every connection of the library, the CLI and the Kotlin SDK — [#127](../../issues/127) — open
- **joiner-credential** — a CSR and a joiner credential through every bootstrap method — [#78](../../issues/78) — open
- **sbom** — a signed SBOM per release artifact and a licence check on every pull request — [#126](../../issues/126) — in progress
- **signed-release-artifacts** — a signature beside every release artifact — [#147](../../issues/147) — open

## Future

None.

## Dependencies

- Up: [go-enclave](https://github.com/jeremyhahn/go-enclave), at the version in [go.mod](go.mod)
- Down: go-xkms, go-qrdb and go-xkey import it; xkey-android is to use the Kotlin SDK
- Standards watch: none; no draft standard is pinned
