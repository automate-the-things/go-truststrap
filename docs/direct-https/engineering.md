# Direct HTTPS bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md). Code: `pkg/truststrap/direct.go`.

## Configuration

```go
type DirectConfig struct {
    ServerURL      string        // Base URL (e.g., "https://kms.example.com:8443"). Required.
    BundlePath     string        // API path. Default: DefaultDirectBundlePath ("/v1/ca/bootstrap")
    ConnectTimeout time.Duration // Timeout for the whole HTTP request, the connect and the handshake included. Default: DefaultDirectTimeout (10s)
    Logger         *slog.Logger  // Default: slog.Default()
}
```

`BundlePath` is appended to `ServerURL` as is, so `ServerURL` has no trailing slash.

The bootstrapper requires an `https://` URL and TLS 1.3, refuses a redirect with `spkipin.ErrRedirect`, and honours the proxy environment variables (`HTTPS_PROXY`, `NO_PROXY`). A fetch that fails or is cancelled closes the connection it was making.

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

A response body over 1 MiB is an error. `BundlePEM` is the body as received. `Certificates` holds the DER bytes of each `CERTIFICATE` block that parses; a block that does not parse is skipped with a warning.

## Server Endpoint

DANE, SPKI pinning, Direct HTTPS and TOFU fetch from the same kind of HTTPS endpoint. This project's [bootstrap server](../bootstrap-server/engineering.md) provides it, and so does its HTTP handler inside your own TLS server. A different service must do this:

- It supports TLS 1.3. The clients accept no older version.
- It answers `GET` on `/v1/ca/bootstrap`, or on the path set in `BundlePath`.
- It returns status 200.
- The body is the CA bundle in PEM form. It is not empty and is at most 1 MiB. The client refuses a larger one.
- The body holds at least one valid certificate. Direct HTTPS and DANE fail without one; SPKI pinning and TOFU return an empty `Certificates` list.
- For DANE, a CA certificate in the body must match a DANE-TA (usage 2) TLSA record. This also applies to a filtered response.
- It applies the optional query parameters `store_type` and `algorithm`. The client does not filter the response.

## Errors

| Error | Returned when |
|---|---|
| `ErrInvalidConfig` | The configuration is nil or `ServerURL` is empty. |
| `ErrDirectFetchFailed` | The request fails, the status is not 200, the body is empty, it is over 1 MiB, or it contains no valid certificate. The cause is wrapped; a status other than 200 is a `*spkipin.ServerError`. |
