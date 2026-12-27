# SPKI pinning bootstrap: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md), [cli.md](cli.md), [user.md](user.md).

## Overview

SPKI (Subject Public Key Info) pinning checks a TLS 1.3 connection against a pin that the client already holds, instead of a CA chain. The pin is a hash of the server's public key. The client therefore does not need the CA certificate first -- it needs a short pin distributed out-of-band.

There are two forms:

| Form | Who checks what | Use |
|------|-----------------|-----|
| One-sided | The client checks the server's key. The server does not know the client. | A node that joins |
| Two-sided | Each side presents a certificate that carries its key, and checks the other side's key against a pin inside the handshake. | Two devices that are already paired |

## How It Works

1. The client connects to an `https://` URL with TLS 1.3
2. The server proves in the handshake that it holds the private key of its own certificate
3. The client compares the pin with that key. If they differ, the handshake fails
4. The client fetches the CA bundle over the TLS connection

```
Client                              Server
  |                                   |
  |-- TLS 1.3 handshake ------------->|
  |<-- certificate, proof of its key -|
  |                                   |
  [hash(cert.RawSubjectPublicKeyInfo), the pin's hash]
  [Compare with expected pin]
  |                                   |
  |-- certificate, proof of its key ->|  (two-sided form only)
  |                    [Compare with the client's pin]
  |                                   |
  |-- GET /v1/ca/bootstrap ---------->|  (TLS)
  |<-- CA bundle (PEM) ---------------|
  |                                   |
  [Return the bundle to the caller]
```

The library returns the bundle, and the command line writes it to stdout or a file. Neither writes a trust store; installing the bundle is the caller's step.

### Which certificate the pin must match

The pin is checked against the end-entity certificate only: the first one the peer sends, whose key it proves. A pin that matches another certificate in the peer's list does not verify, because anybody can send a copy of a certificate they hold no key for.

### The hash of a pin

A pin states its hash: `SHA-384:<hex>`. The hash is SHA-256, SHA-384 or SHA-512. A pin that is only a hex digest is SHA-256. The names are the canonical names of go-xkms's cryptographic agility contract and are matched exactly.

A caller can limit the hashes it accepts. A pin is checked in this order: its hash is known, its hash is in the caller's list, its digest is hex of the right length. Only then is a key hashed and compared. A failed check is a typed error, and no weaker or nearby hash is tried in its place.

Trust on first use follows the same rule. The caller selects the hash of a captured pin. A stored pin keeps the hash it was captured with. A stored pin whose hash the caller no longer accepts is an error; the client does not capture the key again.

### When a refused client finds out

In TLS 1.3 the client finishes its side of the handshake before the server has checked the client's certificate. A client that the server refuses therefore learns it from its first read on the connection. The server sends it no bundle.

### Channel binding

Both ends of a session can compute the same 32-byte value from it, the `tls-exporter` channel binding of [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266). It differs between sessions. Data that a caller binds to the value cannot be used on another session.

### Key exchange

By default the standard library chooses the key-exchange group, and it puts hybrid post-quantum groups first. The caller can pass its own list. The Kotlin SDK uses the groups of the platform's TLS provider; the providers of current JVMs have no hybrid group.

## Security Considerations

- SPKI pinning does not validate a CA chain, a host name or a validity period. Distribute the pin over a channel that you trust.
- `InsecureSkipVerify` in the Go configuration is intentional: it turns off CA chain validation, and `VerifyConnection` checks the pin on every connection.
- TLS 1.3 is the only version. Either side refuses an older one.
- Session tickets are disabled, so every connection performs a full handshake.
- The pin format is validated on construction: a known hash that the caller accepts, and a hex digest of exactly that hash's length.
- Digests are compared in constant time.
- A response body over 1 MiB (`MaxResponseSize`) is an error, to prevent memory exhaustion. It is never cut short.
- The pin is stable across certificate renewals if the same key pair is reused, reducing operational churn.
- If a key pair changes, distribute the new pin to the other side before you use the new key.
