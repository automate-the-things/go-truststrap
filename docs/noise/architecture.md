# Noise Bootstrap: Architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Overview

The Noise bootstrap method fetches a CA bundle over raw TCP through a channel
that authenticates the server and encrypts the exchange. The client needs only
the server's static public key, distributed out-of-band. No TLS, certificate or
PKI is involved. It suits environments where DANE/DNSSEC is not available.

The listener speaks two suites, and each connection uses exactly one:

| Suite byte | Suite | Server public key |
|---|---|---|
| `0x01` | `Noise_NK_25519_ChaChaPoly_SHA256`, the [Noise Protocol Framework](https://noiseprotocol.org/) NK pattern | 32-byte Curve25519 key |
| `0x02` | `TSBOOT1_P256_AESGCM_SHA256`, a separate protocol, not a Noise pattern | 65-byte uncompressed P-256 point |

This page covers the exchange as a whole and the Noise_NK suite. The P-256
handshake is described in
[approved-handshake](../approved-handshake/architecture.md), and the choice
between suites in [suite-negotiation](../suite-negotiation/architecture.md).

The Go library offers both suites. The `truststrap` CLI offers only Noise_NK.

### FIPS

Noise_NK needs X25519, which is refused in a `-tags fips` build and in any
build running under `GODEBUG=fips140=only`. Both ends then refuse the suite with
`ErrFIPSUnsupported` before any key agreement. The P-256 suite runs
over the same listener, client and facade; provision the server's P-256 key
instead. Because the CLI has no P-256 option, its Noise verbs and `serve` do
not work in those modes. See [FIPS 140-3 mode](../fips/architecture.md).

## How It Works

In the NK pattern the initiator has no static key ("N") and the responder's
static key is known in advance ("K"). The client authenticates the server; the
server does not authenticate the client.

```
Client (initiator)                       Server (responder)
  |                                        |
  |-- TCP connect ------------------------>|
  |                                        |
  |-- version, suite, msg1 [e, es] ------->|  Client ephemeral key
  |<-- msg2 [e, ee] -----------------------|  Server ephemeral key; handshake done
  |                                        |
  |== Encrypted channel ===================|
  |                                        |
  |-- get_ca_bundle request -------------->|  Encrypted JSON
  |<-- CA bundle response -----------------|  Encrypted JSON
  |                                        |
  [Close]
```

The client's first frame starts with a protocol version byte and a suite byte.
Both are bound into the handshake transcript, so changing either on the wire
makes the handshake fail. The client sends its request only after it has
processed the server's reply, which proves possession of the pinned key.

A connection carries one request and one response, then the server closes it.
After the handshake, both sides hold symmetric transport keys. The AEAD depends
on the suite: ChaCha20-Poly1305 for Noise_NK, AES-GCM for the P-256 suite.

Frame layout and message schemas are in
[engineering.md](engineering.md#wire-protocol).

## Components

| Package | Holds |
|---|---|
| `pkg/noiseproto` | Curve25519 static keys in protected memory, and a general Noise session for the NK and XX patterns |
| `pkg/noiseproto/bootstrap` | The TCP server and client, framing, suite selection and the CA bundle request |
| `pkg/p256proto` | The P-256 suite's handshake and static keys |
| `pkg/truststrap` | `NoiseBootstrapper`, the facade that takes hex keys and drives the client above |

The server obtains its bundle from a `BundleProvider` and holds no bundle of
its own.

## Channel binding

A completed `noiseproto.Session` exposes its Noise handshake hash, the value
the Noise specification designates for channel binding. Both ends compute the
same value and neither can choose it alone. The hash commits to the ephemeral
keys as well as the static ones, so it identifies the **session**, not the pair
of identities: two handshakes between the same two keys give different bindings.

An application can therefore bind a signature, an attestation or a challenge
response to the connection it was produced on. A peer that relays a challenge
onto a second session cannot pass the answer off as its own, because the answer
commits to the other session's binding. A value derived from the static keys
alone would prevent relaying to a different identity, but could not separate
two concurrent sessions between the same keys.

The accessor belongs to `noiseproto.Session`. The bootstrap client and server
do not expose a binding.

## Security Considerations

- **Server authentication only.** The server does not authenticate the client.
  Any client that knows the server's public key can fetch the bundle, which
  contains public certificates.
- **The server public key is the root of trust.** An attacker who substitutes
  it can impersonate the server. Distribute it through a trusted channel; see
  [user.md](user.md).
- **Forward secrecy.** Transport keys depend on ephemeral Diffie-Hellman keys
  that are not stored. A later compromise of the static key alone does not
  reveal the content of recorded sessions.
- **Handshake state is dropped, not zeroed.** The code releases its reference
  when the handshake completes. In the Noise suite, ephemeral, chaining and
  cipher keys stay on the ordinary heap until the garbage collector reclaims
  them, and are not wiped. See
  [Private Key Memory Protection](engineering.md#private-key-memory-protection).
- **Resource limits.** The server applies a per-IP rate limit, a cap on
  concurrent connections, and read and write deadlines on each frame. They
  reduce load; they do not stop a distributed flood. Use firewall rules to
  admit only the networks that bootstrap from this server.
- **Strength.** Curve25519, ChaCha20-Poly1305 and SHA-256 target the 128-bit
  security level.
- **No certificate validation of the transport.** Trust in the connection rests
  on the pinned key alone.
