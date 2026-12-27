# go-truststrap roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-12-27
> Changes are proposed by docs-only PR.

## Mission

Layer 0 library for PKI trust bootstrap: a new node obtains its first CA bundle safely.
Methods: DANE, Noise, SPKI-pinned TLS, direct HTTPS and embedded, with TOFU as an explicit opt-in.
Consumers serve bundles through the `BundleProvider` interface and fetch them through one client API.

## Current milestone

[Release candidate (M6)](https://github.com/jeremyhahn/go-truststrap/milestone/6), target kind RC.

## Now

- [#137](https://github.com/jeremyhahn/go-truststrap/issues/137), [#143](https://github.com/jeremyhahn/go-truststrap/issues/143) bootstrap over TLS only: Noise removed, the bootstrap server on TLS 1.3 — in review
- [#142](https://github.com/jeremyhahn/go-truststrap/issues/142) DNSSEC-validating resolver — in review
- [#144](https://github.com/jeremyhahn/go-truststrap/issues/144) hash of the SPKI pin as a setting — in progress
- [#131](https://github.com/jeremyhahn/go-truststrap/issues/131) documentation true to main — in progress
- [#126](https://github.com/jeremyhahn/go-truststrap/issues/126) signed SBOM and licence check — plan waits for acceptance

## Next

- [#147](https://github.com/jeremyhahn/go-truststrap/issues/147) signed release artifacts — not started
- [#127](https://github.com/jeremyhahn/go-truststrap/issues/127) TLS 1.3 audit — not started
- [#78](https://github.com/jeremyhahn/go-truststrap/issues/78) CSR and joiner credential carried through every bootstrap method — not started
- [#145](https://github.com/jeremyhahn/go-truststrap/issues/145) Kotlin resolver — blocked by [#142](https://github.com/jeremyhahn/go-truststrap/issues/142)
- [#146](https://github.com/jeremyhahn/go-truststrap/issues/146) release candidate scope — blocked by the work above

## Later

Nothing accepted. New work arrives as issues.

## Dependencies

- Up: [go-enclave](https://github.com/jeremyhahn/go-enclave), at the version in [go.mod](go.mod)
- Down: go-xkms (bootstrap subsystem serves CA bundles through `BundleProvider`)

## Non-goals

Ownership boundaries are set in the [specification](docs/SPEC.md#boundaries).
