# Standards reference

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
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

## Handshakes

| Standard | What it covers here | Package |
|----------|---------------------|---------|
| [Noise Protocol Framework, revision 34](https://noiseprotocol.org/noise.html) | `Noise_NK_25519_ChaChaPoly_SHA256`, through `github.com/flynn/noise` | `pkg/noiseproto`, `pkg/noiseproto/bootstrap` |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | The key schedule of `TSBOOT1_P256_AESGCM_SHA256`, with SHA-256, through `crypto/hkdf` | `pkg/p256proto` |
| [NIST SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final): Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography | ECDH on P-256, through `crypto/ecdh`; also the reason FIPS builds refuse X25519 | `pkg/p256proto`, `pkg/noiseproto`, `pkg/noiseproto/bootstrap` |
| [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final): Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters | The P-256 curve | `pkg/p256proto` |
| [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final): Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC | AES-GCM with a random nonce, through `cipher.NewGCMWithRandomNonce` | `pkg/p256proto` |
| [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final): Digital Signature Standard (DSS) | Static-key generation by rejection sampling (Appendix A.2) | `pkg/p256proto` |

`TSBOOT1_P256_AESGCM_SHA256` is this project's own protocol, not a Noise variant.
[Approved handshake](../approved-handshake/architecture.md) describes it.

## Cryptographic module

| Standard | What it covers here | Package |
|----------|---------------------|---------|
| [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final): Security Requirements for Cryptographic Modules | Building and testing against the Go Cryptographic Module in FIPS 140-3 only mode. The standard applies to that module; go-truststrap is not itself a validated module. | All packages, with `-tags fips` and `GODEBUG=fips140=only` |

[FIPS 140-3 mode](../fips/architecture.md) explains what that build refuses and why.
