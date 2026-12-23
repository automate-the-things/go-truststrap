# Direct HTTPS bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md). Code: `pkg/truststrap/direct.go`.

## Configuration

```go
type DirectConfig struct {
    ServerURL      string        // Base URL (e.g., "https://kms.example.com:8443"). Required.
    BundlePath     string        // API path. Default: DefaultDirectBundlePath ("/v1/ca/bootstrap")
    ConnectTimeout time.Duration // Timeout for the whole HTTP request. Default: DefaultDirectTimeout (10s)
    Logger         *slog.Logger  // Default: slog.Default()
}
```

`BundlePath` is appended to `ServerURL` as is, so `ServerURL` has no trailing slash.

The bootstrapper uses Go's default HTTP transport, which honours the proxy environment variables (`HTTPS_PROXY`, `NO_PROXY`).

## Go API

```go
import (
    "fmt"

    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

bootstrapper, err := truststrap.NewDirectBootstrapper(&truststrap.DirectConfig{
    ServerURL: "https://kms.example.com:8443",
})
if err != nil {
    return err
}
defer bootstrapper.Close()

resp, err := bootstrapper.FetchCABundle(ctx, nil)
if err != nil {
    return err
}

fmt.Printf("Fetched %d bytes\n", len(resp.BundlePEM))
```

### Filters

`FetchCABundle` takes the same `CABundleRequest` as every other method. A nil request fetches all certificates.

```go
type CABundleRequest struct {
    StoreType string // "root", "intermediate", "leaf", "end-entity", or ""
    Algorithm string // "RSA", "ECDSA", "Ed25519", "DSA", or ""
}
```

Non-empty values are sent as the query parameters `store_type` and `algorithm`. The server applies them; the client neither validates the values nor filters the response.

### Response

At most 1 MB of the response body is read. `BundlePEM` is the body as received. `Certificates` holds the DER bytes of each `CERTIFICATE` block that parses; a block that does not parse is skipped with a warning.

## Errors

| Error | Returned when |
|---|---|
| `ErrInvalidConfig` | The configuration is nil or `ServerURL` is empty. |
| `ErrDirectFetchFailed` | The request fails, the status is not 200, the body is empty, or it contains no valid certificate. A transport error is wrapped with it. |
