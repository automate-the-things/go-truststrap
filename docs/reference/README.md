# Standards reference

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The published standards that go-truststrap uses or cites, what each one covers
here, and the package that uses it. Each link goes to the publisher.

An entry means that the code or the documentation relies on the standard for the
part described. It is not a claim of full conformance or of certification.

## DNS and DANE

| Standard | What it covers here | Package |
|----------|---------------------|---------|
| [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698): The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA | TLSA record fields, owner names, record generation and matching | `pkg/dane` |
| [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671): The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance | Verification of the presented chain against DANE-TA (2) and DANE-EE (3) records | `pkg/dane` |
| [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858): Specification for DNS over Transport Layer Security (TLS) | Optional DNS over TLS for TLSA lookups (`ResolverConfig.UseTLS`, `dane fetch --dns-over-tls`); a configured server without a port uses 853 | `pkg/dane` |

## TLS and pinning

| Standard | What it covers here | Package |
|----------|---------------------|---------|
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446): The Transport Layer Security (TLS) Protocol Version 1.3 | The one protocol version between a bootstrap client and the server, through `crypto/tls` | `pkg/spkipin`, `pkg/bootstrapserver`, `pkg/truststrap`, `sdk/kotlin` |
| [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266): Channel Bindings for TLS 1.3 | The `tls-exporter` value of a session | `pkg/spkipin`, `sdk/kotlin` |
| [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280): Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | The SubjectPublicKeyInfo field that a pin hashes, and the certificates in a bundle | `pkg/spkipin`, `pkg/truststrap`, `sdk/kotlin` |
| [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final): Secure Hash Standard (SHS) | SHA-256, the hash of a pin | `pkg/spkipin`, `sdk/kotlin` |
| [RFC 5958](https://www.rfc-editor.org/rfc/rfc5958): Asymmetric Key Packages | The PKCS#8 form of the TLS key file | `cmd/truststrap` |

## Cryptographic module

| Standard | What it covers here | Package |
|----------|---------------------|---------|
| [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final): Security Requirements for Cryptographic Modules | Building and testing against the Go Cryptographic Module in FIPS 140-3 only mode. The standard applies to that module; go-truststrap is not itself a validated module. | All packages, with `-tags fips` and `GODEBUG=fips140=only` |

[FIPS 140-3 mode](../fips/architecture.md) explains how the module behaves in that mode.
