# go-truststrap Documentation

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

go-truststrap is a standalone Go library for PKI trust bootstrapping. It provides six methods to retrieve CA certificate bundles before TLS trust is established: DANE, Noise, SPKI pinning, Direct HTTPS, TOFU and Embedded.

## Contents

| Feature | What it covers | Pages |
|---------|----------------|-------|
| `auto-bootstrap` | Trying the configured methods in priority order | [architecture](auto-bootstrap/architecture.md), [engineering](auto-bootstrap/engineering.md), [cli](auto-bootstrap/cli.md) |
| `dane` | Checking the server against TLSA records (RFC 6698), and when DNSSEC applies | [architecture](dane/architecture.md), [engineering](dane/engineering.md), [cli](dane/cli.md), [user](dane/user.md) |
| `noise` | Fetching over an encrypted channel with a pre-shared responder public key | [architecture](noise/architecture.md), [engineering](noise/engineering.md), [cli](noise/cli.md), [user](noise/user.md) |
| `suite-negotiation` | How the Noise client and server choose between the two suites | [architecture](suite-negotiation/architecture.md), [engineering](suite-negotiation/engineering.md) |
| `approved-handshake` | The `TSBOOT1_P256_AESGCM_SHA256` handshake | [architecture](approved-handshake/architecture.md), [engineering](approved-handshake/engineering.md) |
| `spki-pinning` | TLS with a SHA-256 SubjectPublicKeyInfo pin | [architecture](spki-pinning/architecture.md), [engineering](spki-pinning/engineering.md), [cli](spki-pinning/cli.md), [user](spki-pinning/user.md) |
| `direct-https` | An HTTPS request with Go's default TLS settings | [architecture](direct-https/architecture.md), [engineering](direct-https/engineering.md) |
| `embedded` | Reading the bundle from a provider in the same process | [engineering](embedded/engineering.md) |
| `bootstrap-server` | Serving a CA bundle, and running the server under systemd or Docker | [user](bootstrap-server/user.md), [cli](bootstrap-server/cli.md), [engineering](bootstrap-server/engineering.md) |
| `exported-authenticator` | Proving possession of a further certificate on a TLS 1.3 connection (RFC 9261) | [engineering](exported-authenticator/engineering.md) |
| `fips` | Building, running and testing under the Go Cryptographic Module | [architecture](fips/architecture.md), [engineering](fips/engineering.md) |
| `cli` | Installing the CLI, global flags, configuration sources and exit codes | [cli](cli/cli.md), [user](cli/user.md) |
| `public-releasability` | What may be tracked in a publicly released tree, and the gate that checks it | [engineering](public-releasability/engineering.md) |
| `sbom` | The CycloneDX SBOMs of a release: their names, how to make, check and read them | [user](sbom/user.md) |

TOFU is described in the [project README](../README.md#tofu-semantics-and-security-caveat).

Project documents: [roadmap](../ROADMAP.md), [standards reference](reference/README.md).

## Core Interface

All bootstrap methods implement the `Bootstrapper` interface:

```go
type Bootstrapper interface {
    FetchCABundle(ctx context.Context, req *CABundleRequest) (*CABundleResponse, error)
    Close() error
}
```

The `CABundleRequest` supports optional filtering. A nil request, or an empty field, applies no filter:

```go
type CABundleRequest struct {
    StoreType string  // "root", "intermediate", "leaf", "end-entity", or ""
    Algorithm string  // "RSA", "ECDSA", "Ed25519", "DSA", or ""
}
```

The `CABundleResponse` contains:

```go
type CABundleResponse struct {
    BundlePEM    []byte    // PEM-encoded CA bundle
    Certificates [][]byte  // Individual DER-encoded certificates
    ContentType  string    // MIME type
}
```

The library returns the bundle. Installing it in a trust store is the caller's step.

## Method Selection

Choose the method that matches your infrastructure. By default `AutoBootstrapper` tries DANE, Noise, SPKI and Direct, in that order.

- **DANE/TLSA** -- Use when you control DNS and have DNSSEC deployed. TLSA records are DNSSEC-validated only when the client uses a resolver built with `RequireAD: true` that reaches a validating DNS resolver over a trusted path. The default resolver and the CLI do not require it. See [DANE architecture](dane/architecture.md).
- **Noise** -- Use when you can distribute the responder's public key out-of-band. No PKI dependency. The library offers two suites: Noise_NK with a 32-byte Curve25519 key, and the approved suite with a 65-byte P-256 point. The CLI offers Noise_NK only, so its Noise commands do not work in a FIPS build or under `GODEBUG=fips140=only`.
- **SPKI Pinning** -- Use when you can distribute a SHA-256 pin hash out-of-band. Simpler than Noise but requires TLS.
- **Direct HTTPS** -- Use as a last resort when the system already has relevant CA certificates installed.
- **TOFU** -- Use when no out-of-band pin exists and a first-use risk is acceptable. Not in the default `AutoBootstrapper` order: it runs only when `MethodOrder` includes `MethodTOFU` and `AutoConfig.TOFU` is set. The CLI does not offer it.
- **Embedded** -- Use when the key management system runs in the same process. No network required. Not part of `AutoBootstrapper`.
