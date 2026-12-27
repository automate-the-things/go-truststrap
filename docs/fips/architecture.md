# FIPS 140-3 mode: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This page says how the module behaves in FIPS mode, and what the FIPS gate proves. The build settings and the tests are in [engineering.md](engineering.md).

## Summary

Every bootstrap method, the bootstrap server and the CLI run in FIPS 140-3 only mode. There is one code path: no method is switched, replaced or left out in a FIPS build, and the library has no FIPS option and no FIPS error of its own.

This holds because the module does all its cryptography through the Go standard library: TLS 1.3 from `crypto/tls`, and SHA-2 hashes and signature checks from the other `crypto` packages. In FIPS mode the Go Cryptographic Module serves those calls and refuses what is not approved.

## What changes in FIPS mode

The code does not change, but the Go module narrows what TLS may use. It offers only the cipher suites, key-exchange groups and signature algorithms that it permits in this mode. Two effects can show:

- Plain X25519 is not among the key-exchange groups. A peer that supports nothing else cannot connect. A key-exchange list that you pass should hold a group that is permitted, such as P-256.
- A peer certificate with a key or a signature that the module refuses fails the handshake.

A pin is a SHA-256 hash, which is approved.

## The gate

The gate builds and tests the module with the `fips` build tag, under the Go Cryptographic Module in **FIPS 140-3 only** mode. It does so twice, once for each value of `GOFIPS140`:

```
GOFIPS140=v1.26.0 GODEBUG=fips140=only go build -tags fips ./...
GOFIPS140=v1.26.0 GODEBUG=fips140=only go test  -tags fips -count=1 -timeout=900s ./...
GOFIPS140=latest  GODEBUG=fips140=only go build -tags fips ./...
GOFIPS140=latest  GODEBUG=fips140=only go test  -tags fips -count=1 -timeout=900s ./...
```

- `v1.26.0`: Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode.
- `latest`: the toolchain's own crypto code, which has no certificate. This run shows a change in the coming module early.

`make test-fips` runs these four commands and fails if any of them fails. The `fips` job in `.github/workflows/nightly.yml` runs them too, as one matrix leg for each value, with `go vet -tags fips ./...` between the build and the tests. The job runs nightly and on demand. It does not run on a push or a pull request.

The gate does not use `GODEBUG=fips140=on`. That mode loads the module but still permits non-approved algorithms, so a gate that used it could pass while a tested path used one.

## What the gate does and does not prove

**It shows** that the module builds with `-tags fips`, and that the code its tests run does so without a primitive the Go Cryptographic Module refuses. No unit test is excluded from it.

**It does not show:**

- Anything about code that no unit test runs.
- That a dependency uses only approved cryptography. `fips140=only` polices the standard library's crypto packages. It cannot see an implementation in another module that never calls them.
- That a binary or a deployment is FIPS 140-3 validated.

## References

- [Go FIPS 140-3 Cryptographic Module](https://go.dev/doc/security/fips140): `GOFIPS140` and `GODEBUG=fips140`
- [Standards reference](../reference/README.md#cryptographic-module)
