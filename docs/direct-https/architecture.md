# Direct HTTPS bootstrap: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md). Command line: the `direct` method of [`truststrap fetch`](../auto-bootstrap/cli.md).

## Overview

The Direct HTTPS bootstrapper fetches the CA bundle with an HTTPS request that uses TLS 1.3 with Go's default certificate checks. This is a **last-resort fallback** that relies on the operating system having the relevant CA certificates already installed. It provides no additional verification beyond what standard TLS offers.

## When to Use

- The system's CA bundle already contains a certificate that chains to the target server
- The server uses a publicly trusted certificate (e.g., Let's Encrypt)
- No stronger bootstrap method (DANE, SPKI) is available
- As the lowest-priority fallback in an [AutoBootstrapper](../auto-bootstrap/architecture.md) chain

## How It Works

1. The client sends a GET request to the configured URL. Use an `https://` URL
2. The server must support TLS 1.3. Go's TLS library checks the server certificate against the CAs installed on the system, including its hostname and validity period
3. The CA bundle is returned to the caller as PEM and as individual DER certificates

No special verification is performed, and the returned certificates are only parsed. Nothing is written to a trust store; installing the bundle is the caller's step.

## Security Considerations

- This method is **only as secure as the system trust store**. If the system CAs are compromised or missing, this method fails or is vulnerable to impersonation.
- No out-of-band verification is performed. A network attacker with a valid certificate for the server's name from any system-trusted CA can intercept the connection.
- Use this method only when stronger alternatives are unavailable. In an AutoBootstrapper chain, place it last.
- The primary use case is a server with a publicly trusted certificate, where the chicken-and-egg problem does not exist but a uniform bootstrap API is desired.
