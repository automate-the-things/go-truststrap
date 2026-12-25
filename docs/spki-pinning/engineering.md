# SPKI pinning bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [cli.md](cli.md), [user.md](user.md). Code: `pkg/spkipin`, `pkg/truststrap/spki.go`.

Two layers offer this method. `spkipin.Client` returns the PEM bytes. `truststrap.SPKIBootstrapper` wraps it behind the `Bootstrapper` interface that every method implements.

## Configuration

`truststrap.SPKIConfig` and `spkipin.ClientConfig` have the same fields:

```go
type SPKIConfig struct {
    ServerURL      string        // Base URL (e.g., "https://kms.example.com:8443"). Required.
    SPKIPinSHA256  string        // Hex-encoded SHA-256 of the server's SPKI (64 chars). Required.
    ConnectTimeout time.Duration // Timeout for the whole HTTP request. Default: 10s
    Logger         *slog.Logger  // Default: slog.Default()
    BundlePath     string        // API path. Default: spkipin.CABundlePath ("/v1/ca/bootstrap")
}
```

- `BundlePath` is appended to `ServerURL` as is, so `ServerURL` has no trailing slash.
- The pin may be upper or lower case; it is compared in lower case.
- `spkipin.NewClient` writes the defaults into the `ClientConfig` it is given. `NewSPKIBootstrapper` does not change its configuration.
- The client does not use the proxy environment variables.

## Go API

### Fetching with the Bootstrapper Interface

```go
import "github.com/jeremyhahn/go-truststrap/pkg/truststrap"

bootstrapper, err := truststrap.NewSPKIBootstrapper(&truststrap.SPKIConfig{
    ServerURL:     "https://kms.example.com:8443",
    SPKIPinSHA256: pinHex,
})
if err != nil {
    return err
}
defer bootstrapper.Close()

// A nil request fetches all certificates.
resp, err := bootstrapper.FetchCABundle(ctx, &truststrap.CABundleRequest{StoreType: "root"})
```

`resp.BundlePEM` is the response body as received. `resp.Certificates` holds the DER bytes of each `CERTIFICATE` block that parses; a block that does not parse is skipped with a warning. A body with no valid certificate is not an error, so check that `Certificates` is not empty before you use it.

### Fetching with the Client

```go
import "github.com/jeremyhahn/go-truststrap/pkg/spkipin"

client, err := spkipin.NewClient(&spkipin.ClientConfig{
    ServerURL:     "https://kms.example.com:8443",
    SPKIPinSHA256: pinHex,
})
if err != nil {
    return err
}
defer client.Close()

// Fetch all certificates
bundle, err := client.FetchCABundle(ctx, "", "")

// Fetch only root CA certificates using ECDSA
bundle, err = client.FetchCABundle(ctx, "root", "ECDSA")
```

The client returns the body without parsing it.

### Filter Parameters

**Store type**: `"root"`, `"intermediate"`, `"leaf"`, `"end-entity"`, or `""` (all)

**Algorithm**: `"RSA"`, `"ECDSA"`, `"Ed25519"`, `"DSA"`, or `""` (all)

Non-empty values are sent as the query parameters `store_type` and `algorithm`. The server applies them; the client neither validates the values nor filters the response.

### Computing a Pin

```go
// From an x509.Certificate
pin := spkipin.ComputeSPKIPin(cert)
fmt.Println(pin) // 64-char hex string
```

### Verifying a Pin

```go
// Check certificates against an expected pin
err := spkipin.VerifySPKIPin(certs, expectedPin)
```

`VerifySPKIPin` does not validate the format of the pin. `NewPinnedTLSConfig` and `NewClient` do.

### Creating a Pinned TLS Config

```go
// Create a *tls.Config that checks the SPKI pin instead of a CA chain
tlsConfig, err := spkipin.NewPinnedTLSConfig(pinHex)
```

The configuration sets `InsecureSkipVerify`, does the pin check in `VerifyConnection`, disables session tickets and requires TLS 1.2 or later. If you modify it, keep those settings.

## Errors

Errors in `pkg/spkipin`:

| Error | Returned when |
|---|---|
| `ErrNoPinConfigured` | The pin is empty, or `NewClient` gets a nil configuration. |
| `ErrInvalidPinFormat` | The pin is not 64 hex characters. |
| `ErrNoCertificates` | There are no certificates to check. |
| `ErrSPKIPinMismatch` | The pin check fails. |
| `ErrFetchFailed` | `ServerURL` is empty, the request fails, or the status is not 200. |
| `ErrEmptyResponse` | The response body is empty. |

`SPKIBootstrapper` wraps these: construction errors match `truststrap.ErrInvalidConfig`, and fetch errors match `truststrap.ErrFetchFailed`.
