# FIPS 140-3 mode: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

[architecture.md](architecture.md) says how the module behaves in FIPS mode and what the gate proves. This page covers the settings, the tests and what to keep in mind when you change the code.

## Settings

| Setting | Kind | Effect |
|---------|------|--------|
| `GOFIPS140` | build environment | selects the Go Cryptographic Module version; the gate runs with `v1.26.0` and with `latest` |
| `GODEBUG=fips140=only` | run-time environment | the Go module refuses non-approved algorithms |
| `-tags fips` | build tag | adds the tests that run only in the FIPS build. It changes no code that ships |

A binary built without the tag behaves the same under `GODEBUG=fips140=only`.

To build the CLI against the Go Cryptographic Module and run it in that mode:

```bash
GOFIPS140=latest go build -tags fips -o bin/ ./cmd/truststrap
GODEBUG=fips140=only bin/truststrap serve --bundle-file ca-bundle.pem
```

## Tests

`make test-fips` builds every package and runs every unit test in FIPS 140-3 only mode. The integration suite is not part of it.

`cmd/truststrap/fips_test.go` carries the `fips` build constraint. It runs `serve` with a generated key and fetches the bundle from it.

## Maintenance

- Use the `crypto` packages of the standard library, so that the module sees every call.
- Do not add a file with a `fips` or `!fips` constraint to code that ships. One code path is the rule.
- Do not exclude a test from the gate with a `!fips` constraint. A test that cannot run there shows a method that does not work in FIPS mode.
