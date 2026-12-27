# AutoBootstrapper: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md), [cli.md](cli.md).

## Overview

The AutoBootstrapper tries several bootstrap methods in priority order and returns the first successful result. If the preferred method fails (for example, the TLSA lookup fails), it attempts the next one.

It returns the bundle to the caller. It does not write a trust store; installing the bundle is the caller's step.

## Where it fits in enrollment

Bootstrap is a **one-time step** when a node is enrolled:

1. The new node starts without the CA in its trust store. It is given the bootstrap configuration, such as a pin or a DANE host name.
2. AutoBootstrapper fetches the CA bundle.
3. The caller installs the bundle in the node's trust store.
4. Later connections use standard TLS verification against that store.

## Default Priority Order

1. **[DANE/TLSA](../dane/architecture.md)**: the server's TLS chain must match the TLSA records in DNS
2. **[SPKI pinning](../spki-pinning/architecture.md)**: TLS with a pin distributed out-of-band
3. **[Direct HTTPS](../direct-https/architecture.md)**: an HTTPS request checked against the system trust store

Every method that fetches over the network uses TLS 1.3. It refuses a server URL that is not `https://` before it sends anything, and it follows no redirect.

The caller can replace this order. A method without configuration is skipped.

Two other bootstrappers are outside the default order:

- **Trust on first use (TOFU)** is opt-in. It runs only when it is both configured and named in the method order, so a TOFU configuration alone never causes a fallback to trust-on-first-use.
- **[Embedded](../embedded/engineering.md)** is an in-process call and is not an AutoBootstrapper method.

## How It Works

1. The constructor checks that at least one method in the order has a configuration.
2. For each method in order, the AutoBootstrapper creates a new bootstrapper, runs it under the per-method timeout, and closes it.
3. The first success ends the run. A failure is logged and recorded, and the next method starts.
4. If every attempted method fails, the caller gets one error that holds each method's failure.

The `truststrap fetch` command has its own implementation of the same idea. [cli.md](cli.md) lists where it differs from the library.

## Security Considerations

- The AutoBootstrapper can fall through to weaker methods: any failure of a method moves it on to the next one. Configure only methods you accept.
- The resolver that the DANE bootstrapper creates does not require a DNSSEC-authenticated answer. See [DANE architecture](../dane/architecture.md) before relying on DANE as the first method.
- If only Direct HTTPS is configured, the AutoBootstrapper provides no security improvement over a plain HTTPS client.
- The method that succeeded is logged at info level (`bootstrap succeeded`, attribute `method`). The response does not name it, so keep that log if operators need to confirm which method is in use.
- Configure only the methods appropriate for your environment rather than enabling all of them.
