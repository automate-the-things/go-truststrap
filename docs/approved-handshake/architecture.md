# Approved handshake: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`TSBOOT1_P256_AESGCM_SHA256` is a trust-bootstrap handshake built only from FIPS-approved algorithms, implemented in `pkg/p256proto`. It runs alongside `Noise_NK`, which needs X25519 and so cannot run in FIPS 140-3 only mode ([FIPS](../fips/architecture.md)).

| Component | Holds |
|---|---|
| `pkg/p256proto` | The handshake, its key schedule, the one-shot transport and the static key |
| `pkg/noiseproto/bootstrap` | TCP, framing, and the choice of handshake per connection ([suite negotiation](../suite-negotiation/architecture.md)) |

The API, error and memory contracts are in [engineering.md](engineering.md).

## Why a distinct protocol

Under `GODEBUG=fips140=only`:

- `cipher.NewGCM` is refused. Noise uses the message counter as the AEAD nonce and never sends it, so Noise cannot run on the AES-GCM construction that remains.
- `cipher.NewGCMWithRandomNonce` is available. It refuses a caller-supplied nonce and prepends its own (`NonceSize()` is 0, `Overhead()` is 28).
- X25519 is refused; P-256 ECDH is allowed.
- `crypto/hkdf` refuses a secret shorter than 112 bits (see [Split](#split)).

Every primitive is an ordinary `crypto/*` package, available in every build, so there is one code path and one wire format with and without the `fips` tag.

Rejected alternative: Noise with only the DH function changed to P-256. It runs without error under `fips140=only`, because its ChaCha20-Poly1305 comes from `golang.org/x/crypto`, outside the Go Cryptographic Module, but that AEAD is not approved. The absence of X25519 rejections therefore does not show that a handshake uses approved algorithms.

## Properties

As in `Noise_NK`:

- The responder has a long-term static key that the initiator already holds. The handshake authenticates the responder by it.
- The initiator is anonymous. Anyone who holds the responder's public key can complete a handshake.
- An ephemeral-ephemeral key agreement gives forward secrecy: a later compromise of the static key does not open recorded sessions.

## Design

### Naming and identity

```
protocol_name = "TSBOOT1_P256_AESGCM_SHA256"
```

ASCII, 26 bytes, no NUL. It names the version (`TSBOOT1`), the key agreement, the AEAD and the hash. It seeds both the transcript hash and the chaining key, so every derived key is bound to the full algorithm identity.

### Key agreement roles

- `s_r`: the responder's static P-256 key pair. The initiator receives the public part out of band, as 65 uncompressed bytes (`0x04 ‖ X ‖ Y`).
- `e_i`, `e_r`: per-connection ephemeral P-256 key pairs.

Two ECDH operations, in this order:

| Label | Computation | Provides |
|---|---|---|
| `es` | `ECDH(e_i, s_r)` | Responder authentication: on the responder's side only the holder of `s_r`'s private half can derive it |
| `ee` | `ECDH(e_i, e_r)` | Forward secrecy |

### Key schedule

`h` is the transcript hash and `ck` the chaining key, both 32 bytes.

```
Initialise:
  h  = SHA256(protocol_name)
  ck = SHA256(protocol_name)
  MixHash(s_r.pub)                      # pre-message: the key the initiator was given

MixHash(d):
  h = SHA256(h ‖ d)

MixKey(ikm):
  prk     = HKDF-Extract(SHA256, salt = ck, ikm = ikm)
  okm     = HKDF-Expand(SHA256, prk, info = "tsboot1 mixkey", 64)
  ck      = okm[0:32]
  k       = okm[32:64]                  # the AEAD key for the next seal
```

An initiator provisioned with the wrong responder key fails at message 1. Its transcript differs from the responder's from the pre-message on, and its `es` differs too, so the responder's tag check fails.

### Wire format

Each message is one frame: a 2-byte big-endian length, then the payload (`WriteFrame` and `ReadFrame` in `pkg/noiseproto/bootstrap`). The sizes below are payload sizes. Both messages have a fixed size, and any other size is refused.

**Message 1, initiator to responder** (`1 + 1 + 65 + 28 = 95` bytes):

```
offset  size  field
0       1     version   = 0x01
1       1     suite     = 0x02   (0x01 is reserved for Noise_NK)
2       65    e_i.pub   uncompressed P-256 point
67      28    tag1      AEAD seal of the empty plaintext
```

Initiator processing:

```
MixHash(version ‖ suite)
MixHash(e_i.pub)
MixKey(ECDH(e_i, s_r.pub))             # es
tag1 = AEAD-Seal(k, plaintext = "", ad = h)
MixHash(tag1)
```

The responder checks size, version, suite and point, in that order, before any key agreement. It then mirrors these steps and opens `tag1`.

**Message 2, responder to initiator** (`65 + 28 = 93` bytes):

```
offset  size  field
0       65    e_r.pub   uncompressed P-256 point
65      28    tag2      AEAD seal of the empty plaintext
```

Responder processing:

```
MixHash(e_r.pub)
MixKey(ECDH(e_r, e_i.pub))             # ee
tag2 = AEAD-Seal(k, plaintext = "", ad = h)
MixHash(tag2)
```

Each 28-byte tag is a 12-byte random nonce followed by the 16-byte GCM tag of an empty plaintext.

### Split

Both sides, after message 2:

```
okm   = HKDF-Expand(SHA256, prk = ck, info = "tsboot1 split", 64)
k_i2r = okm[0:32]     # initiator -> responder transport key
k_r2i = okm[32:64]    # responder -> initiator transport key
```

The split expands the chaining key directly. `ck` is already an HKDF output, and Noise's equivalent step extracts from empty input keying material, which `crypto/hkdf` refuses under `fips140=only`.

The keys are directional, so a transport frame reflected to its sender does not decrypt.

### Transport and nonces

After the handshake, a connection carries exactly one request and one response, each an AES-256-GCM seal under its own directional key. A sealed frame is 28 bytes longer than its plaintext.

There is no nonce counter. Each of the four keys in a session (`tag1`, `tag2`, request, response) seals one message, and `NewGCMWithRandomNonce` draws the 96-bit nonce from the system random source. The `Transport` type refuses a second seal, and a second successful open, with `ErrTransportConsumed`. A nonce is therefore never reused under a transport key.

### Downgrade resistance

1. **There is nothing to negotiate in the handshake.** The initiator commits to one suite and the responder accepts or refuses it. No message lists alternatives that an attacker could strip.
2. **The key type fixes the suite.** A P-256 public key is 65 bytes and an X25519 public key is 32. A client provisioned with only a P-256 key cannot offer Noise.
3. **The version and suite bytes are in the transcript**, mixed before any key is derived. The responder also rejects any other value before key agreement.
4. **The protocol name seeds `h` and `ck`**, so peers running different protocols do not derive the same keys.

How the choice between the two handshakes resists downgrade is in [suite negotiation](../suite-negotiation/architecture.md#downgrade-resistance).

### Point validation

The responder's static public key and both ephemeral public keys are decoded with `ecdh.P256().NewPublicKey`, which rejects points that are not on the curve. There is no second parser. A decode failure is a typed error, never a fallback.

## What it does not do

- It does not authenticate the initiator.
- It does not negotiate a suite or fall back to another one.
- It does not carry a stream or a second request.
