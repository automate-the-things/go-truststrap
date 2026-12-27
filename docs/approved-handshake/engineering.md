# Approved handshake: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The implementation contract of `pkg/p256proto`. The protocol is in [architecture.md](architecture.md). Most callers use it through `pkg/noiseproto/bootstrap` or `pkg/truststrap` ([suite negotiation](../suite-negotiation/engineering.md)).

## API shape

| Step | Initiator | Responder |
|---|---|---|
| Construct | `NewInitiator(responderStatic []byte)` | `NewResponder(static *StaticKey)` |
| Message 1 | `WriteMessage1() ([]byte, error)` | `ReadMessage1(msg []byte) error` |
| Message 2 | `ReadMessage2(msg []byte) (*Transport, error)` | `WriteMessage2() ([]byte, *Transport, error)` |
| Release | `Destroy()` | `Destroy()` |

- An `Initiator` or `Responder` performs one handshake, in this order. A call out of order, after a terminal failure or after `Destroy` returns `ErrHandshakeState`. A call out of order does not end a valid handshake.
- `Destroy` is idempotent and safe on a nil receiver. Callers must defer it.
- `Transport.Seal(plaintext, additionalData)` works once. `Transport.Open(ciphertext, additionalData)` succeeds once. A frame that fails authentication does not use up the open.
- The static key is a `*p256proto.StaticKey`, a different type from `*noiseproto.StaticKey`, so the two cannot be mixed up at compile time. Its generation and storage are in [suite negotiation](../suite-negotiation/engineering.md#p-256-static-key-persistence).

Exported constants:

| Constant | Value |
|---|---|
| `ProtocolName` | `TSBOOT1_P256_AESGCM_SHA256` |
| `Version` | `0x01` |
| `SuiteNoiseNK` | `0x01` (reserved; this package refuses it) |
| `SuiteP256AESGCM` | `0x02` |
| `PublicKeySize` | 65 |
| `PrivateKeySize` | 32 |
| `TagSize` | 28 |
| `Message1Size` | 95 |
| `Message2Size` | 93 |
| `HexKeySize` | 64 |

## Errors

Failures are `*ProtocolError` values with `Op`, `Kind`, `Detail` and `Err`. `errors.Is` matches both the sentinel in `Kind` and the cause in `Err`. If releasing protected memory also fails, that error is joined to the first one.

| Sentinel | Returned when |
|---|---|
| `ErrInvalidPublicKey` | A public key has the wrong size or is not a point on P-256 |
| `ErrInvalidPrivateKey` | A scalar is invalid, a static key is nil or destroyed, or key generation fails |
| `ErrKeyAgreement` | ECDH or key derivation fails |
| `ErrMessageSize` | A handshake message is not its exact size |
| `ErrUnsupportedVersion`, `ErrUnsupportedSuite` | Message 1 has another version or suite byte |
| `ErrAuthentication` | An AEAD tag does not verify |
| `ErrHandshakeState` | A handshake method is called out of order, or on a finished handshake |
| `ErrCipher` | The AEAD cannot be built, or does not have a 0-byte nonce size and 28-byte overhead |
| `ErrTransportConsumed` | A transport direction is used a second time |
| `ErrProtectedMemory` | Protected memory cannot be allocated, filled or read |
| `ErrBufferSize` | The destination of `EncodeStaticKey` is nil, destroyed or too small |

## Protected memory

This package keeps the following in go-enclave memory (`enclave.ByteAccess`) and reads them only inside `WithBytes` borrows:

- **Static scalar.** Held for the life of the `StaticKey` and frozen read-only. `NewStaticKey` accepts an `enclave.ByteAccess` and nothing else, and copies it.
- **Key schedule.** The chaining key and the current AEAD key share one 64-byte region. It is destroyed when the handshake completes, on every terminal failure, and by `Destroy`.
- **Transport keys.** Two 32-byte regions, destroyed as soon as the two AEADs are built from them.

ECDH shared secrets and HKDF outputs are ordinary slices. They are wiped as soon as the key schedule has absorbed them.

### Locked-memory admission

A responder is built from unauthenticated input, so it takes locked memory as late as it can:

- `NewResponder` locks nothing. `ReadMessage1` locks nothing for a message with a wrong size, version, suite or point.
- A structurally valid message 1 makes `ReadMessage1` allocate the key schedule, before the tag can be checked. `WriteMessage2` then allocates the two transport-key regions.
- Every allocation is admitted against the process's one locked-memory budget (`enclave.ProcessAllocator`) before memory is requested. A refusal fails that one handshake with `ErrProtectedMemory`, wrapping `enclave.ErrBudgetExhausted`, or `enclave.ErrLockedMemoryUnavailable` when the kernel refuses the lock.
- A refusal releases whatever that call had already allocated.
- `Destroy` covers a peer that sends a valid message 1 and goes away.

`NewInitiator` allocates its key schedule at construction.

The consuming binary sizes the budget with `enclave.SetAllocator`, as `cmd/truststrap` does. This package never calls `enclave.SetAllocator` or `enclave.WipeAll`. See [sizing locked memory](../bootstrap-server/engineering.md#sizing-locked-memory).

### Destroying a static key

`StaticKey.Destroy` must not run while a handshake holds the key. If something else destroys the enclave, such as a shutdown sweep with `enclave.WipeAll`, a `ReadMessage1` in progress finishes its key agreement first, and later ones fail with `ErrProtectedMemory`. `PublicBytes` still works after `Destroy`.

### Limits

`crypto/ecdh` keeps the private scalar of each `PrivateKey`, static or ephemeral, on the ordinary heap for the life of that key, and `crypto/aes` keeps an expanded round-key schedule. Neither can be locked or wiped through the standard library. Avoiding them would mean implementing P-256 or AES outside the Go Cryptographic Module. The Noise path has a similar limit; see [private key memory protection](../noise/engineering.md#private-key-memory-protection).

## Verification

Acceptance criterion: every algorithm on this path is reached through the standard library's `crypto/*`, and a full handshake completes under `GODEBUG=fips140=only`.

Tests in `pkg/p256proto`:

| File | Covers |
|---|---|
| `fips_test.go` | A full handshake and transport round trip in FIPS mode, and which primitives that mode refuses. These tests skip when `crypto/fips140.Enabled()` is false. |
| `symmetric_test.go` | `MixKey` and split output against an independent HKDF computation, so a change to the key schedule fails |
| `handshake_test.go`, `failure_test.go` | Handshake order, tampering and failure paths |
| `transport_test.go` | Directional keys, one seal, one open, replay |
| `protected_test.go`, `lifetime_test.go`, `lockedmemory_rlimit_linux_test.go` | Budget exhaustion, release on every path, kernel refusal |
| `keys_test.go`, `keys_generate_test.go`, `persist_test.go` | Static-key construction, generation and encoding |

`make test-fips` runs the suite with `-tags fips` and `GODEBUG=fips140=only`, once with `GOFIPS140=v1.26.0` and once with `GOFIPS140=latest`.
