# SPKI pinning bootstrap: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md), [cli.md](cli.md), [user.md](user.md).

## Overview

SPKI (Subject Public Key Info) pinning checks a TLS connection against a SHA-256 pin that the client already holds, instead of a CA chain. The client therefore does not need the CA certificate first -- it needs a 64-character hex pin distributed out-of-band.

## How It Works

1. The client connects to the configured URL with `InsecureSkipVerify: true` (skip CA chain validation). Use an `https://` URL
2. The `VerifyConnection` callback checks the pin
3. If the pin does not match, the TLS handshake fails
4. The client fetches the CA bundle over the TLS connection

```
Client                              Server
  |                                   |
  |-- TLS handshake ----------------->|
  |<-- Server certificate chain ------|
  |                                   |
  [SHA-256(cert.RawSubjectPublicKeyInfo)]
  [Compare with expected pin]
  |                                   |
  |-- GET /v1/ca/bootstrap --------->|  (TLS)
  |<-- CA bundle (PEM) ---------------|
  |                                   |
  [Return the bundle to the caller]
```

Session tickets are disabled, so every connection performs a full handshake. The minimum version is TLS 1.2.

The library returns the bundle, and the command line writes it to stdout or a file. Neither writes a trust store; installing the bundle is the caller's step.

## Security Considerations

- SPKI pinning does not validate a CA chain. Distribute the pin over a channel that you trust.
- `InsecureSkipVerify` is intentional: it turns off CA chain validation, and `VerifyConnection` checks the SPKI pin.
- The pin format is validated on construction: it must be exactly 64 hex characters (32 bytes SHA-256).
- At most 1 MB (`MaxResponseSize`) of a response body is read, to prevent memory exhaustion.
- The pin is stable across certificate renewals if the same key pair is reused, reducing operational churn.
- If the server's key pair changes, the pin must be redistributed to all clients before the old certificate expires.
