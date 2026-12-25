# Suite negotiation: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`pkg/noiseproto/bootstrap` speaks two trust-bootstrap handshakes over one TCP listener, chosen per connection by a suite byte:

| Suite byte | Suite | Handshake core | FIPS |
|---|---|---|---|
| `0x01` (`SuiteNoiseNK`) | `Noise_NK_25519_ChaChaPoly_SHA256` | `flynn/noise` | not approved |
| `0x02` (`SuiteP256AESGCM`) | `TSBOOT1_P256_AESGCM_SHA256` | `pkg/p256proto` | approved algorithms |

There is no negotiation round trip. The client commits to one suite in its first frame, and the server accepts or refuses it. A menu of suites was rejected because an attacker could strip or rewrite it.

`pkg/p256proto` defines the version and suite bytes. The packages above it re-export the suite bytes. The approved suite's design is in [approved handshake](../approved-handshake/architecture.md), and the Noise suite's in [Noise](../noise/architecture.md).

## Wire format

Every frame is a 2-byte big-endian length followed by up to 65535 bytes of payload. A connection carries four frames:

```
client -> server (frame 1):  version(0x01) || suite || body
server -> client (frame 2):  handshake message 2
client -> server (frame 3):  encrypted request
server -> client (frame 4):  encrypted response
```

Frame 2 has no header, because the client already knows which suite it chose.

| Payload | Noise (`0x01`) | P-256 (`0x02`) |
|---|---|---|
| Frame 1, with header | 50 bytes | 95 bytes |
| Frame 2 | 48 bytes | 93 bytes |
| Added to each plaintext in frames 3 and 4 | 16 bytes | 28 bytes |

Each suite binds the two header bytes into its own transcript:

- **P-256.** Message 1 already begins with `version || suite`, and the core mixes those bytes into its transcript hash. The client sends message 1 unchanged as frame 1. The server gives the whole frame to `Responder.ReadMessage1`, which checks and mixes the same two bytes.
- **Noise.** Noise message 1 has no such prefix, so the client prepends the header and the server strips it. Both set the two bytes as the Noise prologue, which enters the handshake hash before message 1.

The server checks a first frame in this order:

1. Shorter than two bytes: `ErrHandshakeFailed`.
2. A version other than `0x01`: `ErrUnsupportedVersion`.
3. The suite byte, by the policy below.

A Noise message 1 without the header is refused. There is no fallback to a headerless wire.

## Suite selection policy

Both ends first determine whether this process can run the Noise suite. They probe it: they build the Noise cipher suite and generate an X25519 key pair. If either fails, Noise is refused in this process.

| Process | Noise |
|---|---|
| Built with `-tags fips` | refused |
| Running under `GODEBUG=fips140=only`, with any build | refused |
| Running under `GODEBUG=fips140=on`, without the tag | available, because this mode still permits X25519 |
| Otherwise | available |

`crypto/fips140.Enabled()` is true in both runtime modes and cannot tell them apart, so it is not used here.

**Server**, per connection, on the suite byte it reads:

| Suite read | Noise refused in this process | Key for that suite | Outcome |
|---|---|---|---|
| `0x02` | either | configured | run the P-256 responder |
| `0x02` | either | missing | refuse, `ErrUnsupportedSuite` |
| `0x01` | yes | either | refuse before any key agreement, `ErrFIPSUnsupported` |
| `0x01` | no | configured | run the Noise responder |
| `0x01` | no | missing | refuse, `ErrUnsupportedSuite` |
| other | either | — | refuse, `ErrUnsupportedSuite` |

The server logs a refusal and closes the connection. It sends no error frame, so the client sees a failed handshake.

**Client**, in `Connect`, before it dials:

| `ClientConfig.Suite` | Noise refused in this process | Outcome |
|---|---|---|
| `0x02` | either | P-256; without its key, `ErrHandshakeFailed` |
| `0x01` | yes | `ErrFIPSUnsupported` |
| `0x01` | no | Noise; without its key, `ErrHandshakeFailed` |
| `0` (default) | yes | P-256; without its key, `ErrFIPSUnsupported` |
| `0` (default) | no | Noise if its key is configured, otherwise P-256 |

A client that holds both keys therefore offers Noise by default wherever Noise is available. Set `Suite` to `0x02` to use the approved suite there.

`truststrap.NoiseBootstrapper` passes its keys and `Suite` to this client, and `AutoBootstrapper` reaches the transport through it, so the policy exists in one place.

## Downgrade resistance

An attacker on the path can change the first frame, but the server and client do not then complete a session:

| Change to frame 1 | Result |
|---|---|
| P-256 suite byte `0x02` changed to `0x01` | A server that refuses Noise, or has no Noise key, refuses the connection. Otherwise the server reads a P-256 body as Noise message 1, and the handshake fails. |
| Noise suite byte `0x01` changed to `0x02` | The P-256 responder refuses the frame, because its size is wrong. A server without a P-256 key refuses the suite. |
| Version byte changed | `ErrUnsupportedVersion`, before the suite is read. |
| Header removed from a Noise message 1 | The first two bytes of the ephemeral key are read as the header. They normally fail the version or suite check. If they pass, the handshake fails. |

The client never retries with another suite.

In a process that refuses Noise, the client offers only `0x02` and the server accepts only `0x02`, so there is no second suite to downgrade to.
