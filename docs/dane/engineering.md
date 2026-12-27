# DANE/TLSA Bootstrap: Engineering

> **Status: NORMATIVE** · Scope: `pkg/dane` and the DANE bootstrapper in `pkg/truststrap` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md) (design and DNSSEC), [cli.md](cli.md), [user.md](user.md).

## Configuration

### `dane.ResolverConfig`

```go
type ResolverConfig struct {
    Server        string        // DNS server address (e.g., "8.8.8.8:53"), empty = /etc/resolv.conf
    UseTLS        bool          // Enable DNS-over-TLS
    TLSServerName string        // SNI for DNS-over-TLS connections
    RequireAD     bool          // Require the DNSSEC AD flag (zero value: not required)
    Timeout       time.Duration // DNS query timeout (default: 5s)
}
```

- `RequireAD` has no default other than the zero value, `false`. Set it explicitly; see [DNSSEC Requirement](architecture.md#dnssec-requirement).
- `Server` without a port gets `:53`, or `:853` with `UseTLS`. Write an IPv6 address with brackets and a port, such as `[2001:db8::1]:53`.
- With an empty `Server`, the first nameserver in `/etc/resolv.conf` is used on that file's port, also when `UseTLS` is set. Set `Server` when you use DNS-over-TLS.
- Without `UseTLS` the query goes over UDP. There is no retry over TCP.

### `truststrap.DANEConfig`

| Field | Default | Meaning |
|---|---|---|
| `ServerURL` | required | Base URL, such as `https://kms.example.com:8443` |
| `Hostname` | from `ServerURL` | Name for the TLSA lookup and the hostname check |
| `Port` | from `ServerURL`, else 443 | Port for the TLSA lookup |
| `DNSServer` | none | DNS server for the built-in resolver |
| `DNSOverTLS` | `false` | Sets `ResolverConfig.UseTLS` |
| `DNSTLSServerName` | none | Sets `ResolverConfig.TLSServerName` |
| `Resolver` | none | A `TLSAResolver` to use instead of the built-in one; the `DNS*` fields are then ignored |
| `ConnectTimeout` | 10s (`DefaultDANETimeout`) | Timeout for the HTTP request, the connect and the handshake included. The TLSA lookup has the resolver's own timeout |
| `BundlePath` | `/v1/ca/bootstrap` (`DefaultDANEBundlePath`) | Path of the bundle endpoint |
| `Logger` | `slog.Default()` | Structured logger |

Set either `DNSServer` or `Resolver`. With neither, the constructor succeeds, but `FetchCABundle` returns `ErrDNSLookupFailed`: the bootstrapper does not fall back to the system resolver. To use the system resolver, pass a `dane.Resolver` built with an empty `Server`.

The built-in resolver does not require the AD flag.

## Go API

### Fetching a bundle

```go
import (
    "github.com/jeremyhahn/go-truststrap/pkg/dane"
    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

resolver, err := dane.NewResolver(&dane.ResolverConfig{
    Server:    "127.0.0.1:53", // a DNSSEC-validating resolver
    RequireAD: true,
})
if err != nil {
    return err
}

bootstrapper, err := truststrap.NewDANEBootstrapper(&truststrap.DANEConfig{
    ServerURL: "https://kms.example.com:8443",
    Resolver:  resolver,
})
if err != nil {
    return err
}
defer bootstrapper.Close()

resp, err := bootstrapper.FetchCABundle(ctx, &truststrap.CABundleRequest{})
if err != nil {
    return err
}
// resp.BundlePEM is the response body. Installing it is the caller's step.
```

- `StoreType` and `Algorithm` in the request are sent as the `store_type` and `algorithm` query parameters when set.
- The server must support TLS 1.3.
- A response over 1 MiB is an error.
- Certificates that do not parse are logged and left out of `resp.Certificates`. `resp.BundlePEM` is the body as received and still contains them.

### TLSA lookup

```go
records, err := resolver.LookupTLSA(ctx, "kms.example.com", 443)
```

The query name is `_443._tcp.kms.example.com.`. The query sets the DNSSEC OK bit whether or not `RequireAD` is set.

### Matching

```go
// One certificate against one record.
err := dane.VerifyTLSA(cert, record)

// A bundle against several records: nil if any certificate matches any record.
err = dane.VerifyTLSABundle(certs, records)

// A TLS-presented chain against several records, per RFC 7671.
err = dane.VerifyPeerChain(chain, records, "kms.example.com")
```

`VerifyTLSA` and `VerifyTLSABundle` compare association data only. They do not look at the record's usage, the hostname, the validity period or the issuer. `VerifyPeerChain` applies the [rules for each usage](architecture.md#how-the-chain-is-matched).

### TLS configuration

```go
// Looks up the records first, so a caller can choose another method
// before dialing.
cfg, err := dane.NewVerifiedTLSConfig(ctx, "kms.example.com", 443, resolver)
```

```go
// When the records are already resolved.
cfg, err := dane.NewVerifiedTLSConfigFromRecords(records, "kms.example.com")
```

The records are fixed when the config is built. Build a new config for each connection attempt so that DNS TTLs are honored.

`NewVerifiedTLSConfig` takes a `dane.TLSALookuper`, which `*dane.Resolver` satisfies:

```go
type TLSALookuper interface {
    LookupTLSA(ctx context.Context, hostname string, port uint16) ([]*TLSARecord, error)
}
```

### Computing and generating records

```go
// Association data only.
data, err := dane.ComputeTLSAData(cert, dane.SelectorSPKI, dane.MatchingSHA256)
```

```go
// DANE-TA, SPKI, SHA-256.
rec, err := dane.GenerateTLSARecord(cert, "kms.example.com", 443)
if err != nil {
    return err
}
fmt.Println(rec.ZoneLine)
// _443._tcp.kms.example.com. IN TLSA 2 1 1 a1b2c3d4...
```

```go
// Any usage, selector and matching type.
rec, err := dane.GenerateTLSARecordFull(cert, "kms.example.com", 443,
    dane.UsageDANEEE, dane.SelectorSPKI, dane.MatchingSHA256)
```

```go
// The four DANE-TA records: both selectors with SHA-256 and SHA-512.
records, err := dane.GenerateCommonTLSARecords(cert, "kms.example.com", 443)
```

## Errors

### `pkg/dane`

| Error | Returned when |
|---|---|
| `ErrResolverConfig` | The resolver config or lookuper is nil, or `/etc/resolv.conf` is unreadable or lists no nameserver |
| `ErrDNSLookupFailed` | The query failed or the response code was not success |
| `ErrDNSSECRequired` | `RequireAD` is set and the response has no AD flag |
| `ErrNoTLSARecords` | The answer has no TLSA records, or `VerifyTLSABundle` was given none |
| `ErrNoUsableTLSARecords` | No record has usage 2 or 3 |
| `ErrTLSAVerificationFailed` | Nothing matched |
| `ErrUnsupportedSelector`, `ErrUnsupportedMatching` | The selector or matching type is unknown |
| `ErrInvalidCertificate` | A certificate is nil, or the chain or bundle is empty |
| `ErrInvalidHostname`, `ErrInvalidPort`, `ErrInvalidRecord` | The hostname is empty, longer than 253 bytes or contains a NUL (lookup), or empty (generation); the port is 0; the record is nil |

`ErrUnsupportedUsage` is declared but never returned.

### `truststrap.DANEBootstrapper`

| Error | Returned when |
|---|---|
| `ErrInvalidConfig` | The config is nil, `ServerURL` is empty, `ServerURL` cannot be parsed when `Hostname` or `Port` is taken from it, or the built-in resolver cannot be created |
| `ErrDNSLookupFailed` | The TLSA lookup failed, or no resolver is configured. The `pkg/dane` cause is wrapped, so `errors.Is(err, dane.ErrDNSSECRequired)` works |
| `ErrDANEVerificationFailed` | There is no DANE-TA record, the serving chain was rejected, or no bundle certificate matches a DANE-TA record |
| `ErrFetchFailed` | `ServerURL` is not `https://` or names no host, which is checked before the TLSA lookup. The HTTP request failed, the status was not 200, the body was empty or over 1 MiB, or it held no valid certificate |

## Testing with Mock DNS

For tests that need TLSA records without DNS, set `DANEConfig.Resolver` to a test double. `truststrap.TLSAResolver` has one method:

```go
type TLSAResolver interface {
    LookupTLSA(ctx context.Context, hostname string, port uint16) ([]*dane.TLSARecord, error)
}
```

```go
type mockResolver struct {
    records []*dane.TLSARecord
}

func (m *mockResolver) LookupTLSA(ctx context.Context, hostname string, port uint16) ([]*dane.TLSARecord, error) {
    return m.records, nil
}
```

The same type satisfies `dane.TLSALookuper`. A test double bypasses the AD check, which is in `dane.Resolver`.

To test the resolver itself, run a local `github.com/miekg/dns` server on `127.0.0.1:0` and pass its address as `ResolverConfig.Server`. `pkg/dane/resolver_test.go` does this and covers responses with and without the AD flag.

The integration suite in `test/integration` runs the CLI against a CoreDNS server with generated TLSA records. The zone is not signed, so the suite does not exercise DNSSEC.

| Command | Runs |
|---|---|
| `make test-dane` | `pkg/dane` tests |
| `make integration-test` | The integration suite in a container |
| `make integration-test-host` | The integration suite on the host; needs `coredns` on `PATH` |
