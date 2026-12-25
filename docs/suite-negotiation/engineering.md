# Suite negotiation: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

How to configure the two suites of [suite negotiation](architecture.md) and store the P-256 key.

## Configuration

| Type | Noise key (`0x01`) | P-256 key (`0x02`) | Suite |
|---|---|---|---|
| `bootstrap.ServerConfig` | `StaticKey *noiseproto.StaticKey` | `P256StaticKey *p256proto.StaticKey` | from the client's first frame |
| `bootstrap.ClientConfig` | `ServerStaticKey []byte`, 32 bytes | `ServerP256StaticKey []byte`, 65 bytes | `Suite byte` |
| `truststrap.NoiseConfig` | `ServerStaticKey string`, 64 hex characters | `ServerP256StaticKey string`, 130 hex characters | `Suite byte` |

Each type needs at least one key and accepts both. `Suite` is `0` (select by [policy](architecture.md#suite-selection-policy)), `SuiteNoiseNK` or `SuiteP256AESGCM`. `pkg/noiseproto/bootstrap` and `pkg/truststrap` both export the two constants.

What the constructors check:

- `bootstrap.NewServer` returns `ErrHandshakeFailed` without a key, or with a Noise key that is not live. It does not check that a P-256 key is live; a destroyed one fails each connection.
- `bootstrap.NewClient` returns `ErrHandshakeFailed` for a missing key or a wrong key size, and `ErrUnsupportedSuite` for an unknown suite.
- `truststrap.NewNoiseBootstrapper` also refuses a P-256 point that is not on the curve, and a pinned suite without its key. These errors wrap `ErrInvalidConfig`.

No constructor checks whether Noise is available in the process. The client reports `bootstrap.ErrFIPSUnsupported` from `Connect`, before it dials; `NoiseBootstrapper` wraps that in `ErrFetchFailed`.

Where X25519 is refused, `noiseproto.GenerateStaticKey` and `noiseproto.LoadStaticKey` fail with `noiseproto.ErrFIPSUnsupported`. A server there has no Noise key and needs `P256StaticKey`.

## Adopting the approved suite

1. Generate and store a P-256 static key on the server, and set `ServerConfig.P256StaticKey`. Keep `StaticKey` while Noise clients remain.
2. Distribute `P256StaticKey.PublicBytes()` to clients out of band, and set `ServerP256StaticKey`.
3. Set `Suite` to `SuiteP256AESGCM` on the client. With `Suite` zero, a client that holds both keys offers Noise unless its process refuses Noise.

The `truststrap` command configures only Noise keys, for both its server and its client. The approved suite is available through the Go packages.

## Driving the Noise handshake directly

`bootstrap.NoiseSuiteHeader()` returns the two header bytes for the Noise suite. Code that runs the Noise handshake without `bootstrap.Client` must prepend them to message 1 and also set them as the Noise prologue. Without both, the server refuses the connection.

## P-256 static-key persistence

`p256proto.StaticKey` is the server's long-term key. It holds its private scalar in protected memory; the standard library also keeps a copy, see [limits](../approved-handshake/engineering.md#limits).

| Function | Does |
|---|---|
| `GenerateStaticKey()` | Draws a scalar into locked memory and freezes it read-only |
| `NewStaticKey(scalar enclave.ByteAccess)` | Copies a 32-byte scalar into memory the key owns |
| `EncodeStaticKey(dst enclave.ByteAccess, key *StaticKey)` | Writes the scalar to `dst` as `HexKeySize` (64) hex characters |
| `DecodeStaticKey(encoded enclave.ByteAccess)` | Rebuilds the key from exactly 64 hex characters |
| `(*StaticKey).PublicBytes()` | Returns the 65-byte public point |
| `(*StaticKey).Destroy()` | Wipes the scalar and releases its memory |

- The encoded form is the private key in plain hex. Protect the file as you would the key.
- `dst` must be writable and at least 64 bytes. `dst`, `scalar` and `encoded` stay the caller's to destroy.
- The package reads and writes no files. The caller moves the bytes between the enclave and its storage.
- Unlike these functions, `noiseproto.EncodeStaticKey` and `noiseproto.DecodeStaticKey` take ordinary byte slices.
- Destroy the key only after `Server.Stop` has returned nil. `ErrShutdownIncomplete` means workers may still be using it.

## Tests

In `pkg/noiseproto/bootstrap`:

| File | Build | Covers |
|---|---|---|
| `negotiation_policy_test.go` | any | The client selection table |
| `negotiation_test.go` | any | Server dispatch and refusals |
| `p256_test.go` | any | P-256 round trip, wrong key, tampered first frames |
| `negotiation_interop_nofips_test.go` | `!fips` | One server serving both suites, and a downgrade into the Noise reader |
| `fips_probe_nofips_test.go` | `!fips` | The probe under `fips140=on` and `fips140=only` |
| `negotiation_fips_test.go` | `fips` | Noise refused and P-256 served |

`pkg/truststrap/noise_p256_test.go` covers the same suite through `NoiseBootstrapper` and `AutoBootstrapper`.
