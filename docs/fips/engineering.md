# FIPS 140-3 mode: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

[architecture.md](architecture.md) says why Noise_NK is refused in FIPS mode. This page says how the code refuses it and how the tests cover the refusal.

## Isolation

The FIPS boundary is **three helpers in four files**:

| Package | Default build | `-tags fips` build | Helpers that return `ErrFIPSUnsupported` under `-tags fips` |
|---------|---------------|--------------------|--------------------------------------------------------------|
| `pkg/noiseproto` | `dh.go` | `dh_fips.go` | `nkCipherSuite`, `derivePublicKey` |
| `pkg/noiseproto/bootstrap` | `dh.go` | `dh_fips.go` | `nkCipherSuite` |

`bootstrap` has its own helper because its client and server build their own handshake state and do not use a `noiseproto.Session`.

The library's direct X25519 calls go through these helpers. `nkCipherSuite` covers the handshake. A session also calls it before it generates a static key. `derivePublicKey` covers `StaticKey`, whose public key is derived from a private scalar held in protected memory.

Under `-tags fips` the helpers call no X25519. The `flynn/noise` package is still linked, because the exported API uses its types.

## Behaviour in a FIPS build

**No exported declaration is removed.** The API is the same in both builds. A FIPS build refuses at the point of use, with a typed error:

```go
_, err := noiseproto.GenerateStaticKey()
if errors.Is(err, noiseproto.ErrFIPSUnsupported) {
    // X25519 is unavailable. Use the P-256 suite (pkg/p256proto) first;
    // DANE, SPKI and direct HTTPS are the other choices.
}
```

| Call | Default build | `-tags fips` |
|------|---------------|--------------|
| `noiseproto.GenerateStaticKey`, `LoadStaticKey`, `DecodeStaticKey` | key | `ErrFIPSUnsupported` |
| `noiseproto.EncodeStaticKey`, `StaticKey.Destroy`, `StaticKey.WithDHKey`, `StaticKey.PublicBytes`, `WipeBytes`, `WipeDHKey` | works | no key agreement, so no FIPS refusal. No live `StaticKey` can be built |
| `noiseproto.NewSession`, no `LocalStaticKey`, and the pattern needs one (XX, NK responder) | session | `ErrFIPSUnsupported` |
| `noiseproto.NewSession`, NK initiator | session | session; `InitHandshake` then refuses |
| `bootstrap.NewClient`, `NewServer`, `Start`, `Stop`, `Addr` | works | works: they need no key agreement |
| `bootstrap.Client.Connect`, P-256 key set, `Suite` zero or `SuiteP256AESGCM` | handshake | handshake, over the approved suite |
| `bootstrap.Client.Connect`, Noise key only, or `Suite: SuiteNoiseNK` | handshake | `ErrFIPSUnsupported`, before the client dials |
| Server, client offers suite `0x02` | handshake, if the P-256 key is set | the same |
| Server, client offers suite `0x01` | handshake, if the Noise key is set | `ErrFIPSUnsupported`, before any key agreement |
| `truststrap.NewNoiseBootstrapper` | bootstrapper | bootstrapper: availability belongs to the process, not to the configuration |
| `truststrap.NoiseBootstrapper.FetchCABundle`, `ServerP256StaticKey` set, `Suite` zero | CA bundle | CA bundle, over the approved suite |
| `truststrap.NoiseBootstrapper.FetchCABundle`, Noise key only, or `Suite: SuiteNoiseNK` | CA bundle | `bootstrap.ErrFIPSUnsupported`, wrapped in `ErrFetchFailed` |
| `truststrap` DANE, SPKI, direct and TOFU methods | works | no refusal in this library; run with `GODEBUG=fips140=only` |
| `truststrap noise`, `truststrap serve` (CLI) | works | registered, and report the refusal |

`AutoBootstrapper` has no FIPS code of its own. A Noise method that cannot offer a suite fails like any other attempt, and the run continues with the next method. If every method fails, the refusal is in `AggregateError.Attempts`.

## The untagged build under `fips140=only`

An untagged binary contains the X25519 calls. Under `GODEBUG=fips140=only` the Go module rejects them at run time. The library reports `ErrFIPSUnsupported` here too, in two ways.

**`pkg/noiseproto` classifies a failure.** The three `StaticKey` constructors derive a public key. If that fails, `classifyDerivationFailure` asks `crypto/fips140.Enabled()` what the failure means:

- FIPS mode is on: `ErrFIPSUnsupported`, wrapping the module's own error.
- FIPS mode is off: `ErrInvalidKeySize`.

`Enabled()` is also true under `fips140=on`, where X25519 still runs. The code therefore reads it only after a failure, and never to predict one. It does not match the module's message, which is not part of any contract.

The error names the constructor. `errors.Is` matches both the sentinel and the module's error:

```
noise: GenerateStaticKey: X25519 is unavailable under FIPS: crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode
```

**`pkg/noiseproto/bootstrap` probes first.** Its `fipsEnforced` builds the Noise cipher suite and generates a key pair, before a suite is chosen. The probe is not cached.

## Errors

| Sentinel | Returned by |
|----------|-------------|
| `noiseproto.ErrFIPSUnsupported` | static keys and sessions |
| `bootstrap.ErrFIPSUnsupported` | suite selection, client and server handshakes, and `truststrap.NoiseBootstrapper` through `ErrFetchFailed` |

They are two different values. A caller that uses both layers must check both.

## Configuration

| Setting | Kind | Effect |
|---------|------|--------|
| `-tags fips` | build tag | selects the `dh_fips.go` files |
| `GOFIPS140` | build environment | selects the Go Cryptographic Module version; the gate runs with `v1.26.0` and with `latest` |
| `GODEBUG=fips140=only` | run-time environment | the Go module refuses non-approved algorithms |

The library has no FIPS option of its own.

## Tests

### Tests excluded from the gate

A test that needs a real X25519 key or a real Noise handshake cannot pass in a FIPS build. Such tests are in `*_nofips_test.go` files with a `!fips` build constraint. Tests that do not need X25519 stay in the untagged files, so the gate still runs them.

| Package | `!fips` files |
|---------|---------------|
| `pkg/noiseproto` | `keys_nofips_test.go`, `session_nofips_test.go` |
| `pkg/noiseproto/bootstrap` | `server_nofips_test.go`, `ratelimit_nofips_test.go`, `negotiation_interop_nofips_test.go`, `fips_probe_nofips_test.go` |
| `pkg/truststrap` | `noise_nofips_test.go`, `noise_fips140_nofips_test.go` |
| `cmd/truststrap` | `noise_nofips_test.go`, `serve_nofips_test.go`, `keyfile_nofips_test.go`, `keyfile_sync_unix_nofips_test.go` |

### Tests that run only in the FIPS build

These files carry the `fips` build constraint. They check the refusals, and that the approved suite is selected:

| Package | `fips` files |
|---------|--------------|
| `pkg/noiseproto` | `dh_fips_test.go` |
| `pkg/noiseproto/bootstrap` | `dh_fips_test.go`, `negotiation_fips_test.go` |
| `pkg/truststrap` | `noise_fips_test.go` |
| `cmd/truststrap` | `fips_test.go` |

### Tests of the approved suite

The approved suite needs no exclusion:

- `pkg/truststrap/noise_p256_test.go` is untagged. It runs real handshakes against a real P-256 responder in both builds.
- `pkg/p256proto/fips_test.go` is untagged. Its approved-mode tests skip when FIPS mode is off.

### Tests of the refusal in the default build

- **Injected refusal.** The three helpers and both `fipsEnforced` functions are variables, so an untagged test can replace them. `dh_refusal_test.go` in each package and `negotiation_test.go` in `bootstrap` do so, and the default build covers the refusal branches.
- **Real refusal.** `GODEBUG=fips140` is fixed when a process starts. `pkg/noiseproto/dh_refusal_test.go` therefore runs its test binary again under `fips140=only`. `fips_probe_nofips_test.go` and `noise_fips140_nofips_test.go` do the same under `on` and `only`, with real handshakes.

### API surface

`pkg/truststrap/api_surface_test.go` is untagged and compiles in both builds. It names the exported declarations the exemption touches. If either build drops or changes one of them, the test does not compile.

### Coverage

The default build tests Noise_NK. `make coverage` runs that build and requires 90% for each of the `pkg/` trees it lists.

## Maintenance

- Send new X25519 use through the helpers. Do not call `noise.DH25519` or `curve25519` directly. A direct call escapes the boundary.
- Review each new `//go:build !fips` file by hand, because the gate does not see it. Keep the constraint to test files where possible, and add the file to the table above.
- For a new exemption, record in [architecture.md](architecture.md) the primitive, the standard that mandates it, and why it cannot be replaced.
