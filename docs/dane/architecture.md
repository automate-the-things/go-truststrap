# DANE/TLSA Bootstrap: Architecture

> **Status: NORMATIVE** · Scope: go-truststrap Go library and CLI · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md) (Go API), [cli.md](cli.md) (commands), [user.md](user.md) (publishing records).

## Overview

DANE (DNS-Based Authentication of Named Entities) uses TLSA DNS records to associate TLS server certificates with domain names, as defined in [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698). go-truststrap looks up the TLSA records for a server and then fetches the CA bundle. The URL must be `https://`: go-truststrap refuses any other, and accepts the TLS connection only if the server's certificate chain matches those records per [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671). No existing trust store entry for the server is needed.

The result is only as trustworthy as the TLSA answer. go-truststrap does not require a DNSSEC-validated answer by default; see [DNSSEC Requirement](#dnssec-requirement).

## How It Works

1. The client resolves the TLSA records for the target hostname and port.
2. If the resolver was built with `ResolverConfig.RequireAD: true`, a response without the Authenticated Data (AD) flag is rejected. Otherwise the flag is not checked. The default bootstrapper resolver and the CLI do not check it.
3. The client fetches the CA bundle. Use an `https://` URL: on the TLS connection, the serving certificate chain must match the TLSA records, and this replaces WebPKI verification.
4. Library only: at least one certificate in the bundle must match a DANE-TA (usage 2) record. The CLI writes the bundle as received.
5. The bundle is returned to the caller. The library returns bytes; the CLI writes to stdout or to the `--output` file. Neither installs it in a trust store. That is the caller's step.

```
Client                         DNS resolver              Server
  |                                 |                       |
  |-- TLSA query ------------------>|                       |
  |<-- TLSA records ----------------|                       |
  |                                                         |
  [Only with RequireAD: true: reject if AD is not set]      |
  |                                                         |
  |-- HTTPS GET /v1/ca/bootstrap -------------------------->|
  |   [TLS handshake: serving chain checked                 |
  |    against the TLSA records (RFC 7671)]                 |
  |<-- CA bundle (PEM) -------------------------------------|
  |
  [Library only: check bundle against the DANE-TA records]
  [Return the bundle; the caller installs it]
```

### Library and CLI differences

| | `DANEBootstrapper` | `truststrap dane fetch`, `truststrap fetch` |
|---|---|---|
| TLS serving chain checked against TLSA records | Yes | Yes |
| Bundle checked against DANE-TA records | Yes, at least one certificate must match | No |
| Records needed | At least one DANE-TA | At least one DANE-TA or DANE-EE |
| AD flag required | Only with a caller-supplied resolver that requires it | Never; there is no flag for it |
| Response parsed as PEM | Yes, at least one valid certificate | No. The CLI writes the bundle as received |

### Why the channel is checked

The trust-anchor certificate is public. If only the bundle were checked, an interceptor could serve that genuine certificate alongside its own CAs and still pass. The serving chain is therefore checked against the TLSA records as well. The bundle check does not vouch for each certificate: one match is enough, and the rest of the bundle is trusted because of the connection it came over.

### How the chain is matched

Any one matching record is enough.

| Record | Rule |
|---|---|
| DANE-TA (usage 2) | The anchor certificate must be in the chain the server presents. The leaf must then verify to that anchor, including validity period, server-auth key usage and hostname. |
| DANE-EE (usage 3) | The leaf must match the record. Its hostname and validity period are not checked. |
| PKIX-TA, PKIX-EE (usages 0 and 1) | Ignored. They depend on WebPKI validation, which is not available during bootstrap. If no usage 2 or 3 record exists, the fetch fails before connecting. |

## DNSSEC Requirement

DANE depends on DNSSEC. Without it, an attacker who can change DNS answers can supply TLSA records that match its own certificate and direct the client to a malicious CA.

go-truststrap checks the AD flag only when asked:

- `dane.ResolverConfig.RequireAD` is a plain `bool`. Its zero value is `false`, which accepts responses without the AD flag.
- With `RequireAD: true`, a response without the flag fails with `dane.ErrDNSSECRequired`.
- The resolver that `truststrap.NewDANEBootstrapper` builds from `DANEConfig` does not set `RequireAD`, and `DANEConfig` has no field for it.
- The CLI does not set it and has no flag for it.

To require it, build the resolver yourself and pass it in `DANEConfig.Resolver`:

```go
resolver, err := dane.NewResolver(&dane.ResolverConfig{
    Server:    "127.0.0.1:53", // a DNSSEC-validating resolver
    RequireAD: true,
})
if err != nil {
    return err
}

bootstrapper, err := truststrap.NewDANEBootstrapper(&truststrap.DANEConfig{
    ServerURL: "https://kms.example.com",
    Resolver:  resolver,
})
if err != nil {
    return err
}
defer bootstrapper.Close()
```

The AD flag is the resolver's statement that it validated the answer. go-truststrap does not validate DNSSEC signatures itself. `RequireAD` is therefore meaningful only when the resolver validates DNSSEC and the path to it is protected, for example a resolver on the same host or one reached over DNS-over-TLS.

## Security Considerations

- Set `RequireAD: true` and use a trusted validating resolver. Without both, the TLSA records are ordinary DNS data and give no proof of the server's identity.
- DANE-TA (usage 2) is the recommended usage for CA bundle bootstrapping: it does not need a WebPKI chain, and the library requires at least one such record.
- `dane.NewVerifiedTLSConfig` turns off WebPKI verification and installs a `VerifyConnection` callback as the only verifier. Session tickets are disabled, so every connection makes a full handshake through that callback.
- Association data is compared with `crypto/subtle.ConstantTimeCompare`.
- DNS-over-TLS protects the query between the client and the resolver. It does not replace DNSSEC validation by the resolver.
- In [automatic bootstrap](../auto-bootstrap/architecture.md), a DANE failure moves on to the next configured method. Configure only methods whose trust model you accept.
