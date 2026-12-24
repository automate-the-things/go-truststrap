# TOFU bootstrap: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md). Code: `pkg/truststrap/tofu.go`, `pkg/truststrap/pinstore.go`.

## Overview

Trust on first use (TOFU) records the server's public key the first time a client contacts it, and uses that record for later fetches. The record is a pin: the SHA-256 hash of the SubjectPublicKeyInfo in the server's leaf certificate.

TOFU needs no key, pin or DNS record in advance. The cost is that nothing authenticates the first connection.

## When to Use

Use TOFU only when both are true:

- No stronger method is available at first contact, because no pin, Noise key or TLSA record can be given to the client in advance.
- The first connection is unlikely to be intercepted, for example on a provisioning network or on localhost.

If you can deliver a pin in advance, use [SPKI pinning](../spki-pinning/architecture.md) instead.

## How It Works

Each fetch starts by asking the caller's `PinStore` for a pin for the server's host and port.

**No pin stored (first use):**

1. The client opens a TLS connection without certificate chain or host name checks, and reads the server's leaf certificate.
2. It closes the connection. It sends no application data on it.
3. It computes the pin and logs a warning that the pin was captured without authentication.
4. If a `ConfirmFunc` is set, it receives the pin. An error from it stops the bootstrap, and the pin is not stored.
5. The client stores the pin.
6. It fetches the bundle over a new connection, with the stored pin.

**Pin stored:** only step 6 runs.

The fetch uses the same client as the SPKI pinning method.

The pin is stored before the bundle is fetched. If the fetch then fails, the pin stays in the store and the next call uses it.

## Opt-In Only

`MethodTOFU` is not in `DefaultMethodOrder`. [AutoBootstrapper](../auto-bootstrap/architecture.md) uses TOFU only when the caller puts `MethodTOFU` in `MethodOrder` and also sets `AutoConfig.TOFU`. A TOFU configuration alone never causes a fallback to trust on first use.

The CLI does not offer TOFU.

## Security Considerations

- **The first connection is not authenticated.** Whoever answers it chooses the key that is stored, and so can supply the CA bundle.
- **Confirm the pin where you can.** `ConfirmFunc` is the only check on a new pin. Without it, a new pin is accepted. The warning in the log is written for every new pin, with or without `ConfirmFunc`. Compare the pin with a value from another channel, such as the output of `truststrap spki show` on the server's certificate.
- **Protect the pin store.** Anyone who can write to it can choose the pin, and anyone who can delete from it can cause a new first use.
- **Use durable storage.** `MemoryPinStore` loses its pins when the process ends, so each restart is a new first use.
- **A fetch that finds a stored pin never replaces it.** To accept a new server key, an operator checks the change and deletes the old pin. The next fetch is again a first use.
- **First use is not serialised.** Two calls that contact the server at the same time, in one process or in two, can each capture and store a pin. The store decides which one remains.
