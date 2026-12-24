# TOFU bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md). Code: `pkg/truststrap/tofu.go`, `pkg/truststrap/pinstore.go`.

## Configuration

```go
type TOFUConfig struct {
    ServerURL      string        // Base URL (e.g., "https://kms.example.com:8443"). Required.
    PinStore       PinStore      // Where pins are kept. Required.
    ConfirmFunc    func(ctx context.Context, pin *Pin) error // Optional check on a new pin.
    ConnectTimeout time.Duration // Default: DefaultTOFUTimeout (10s)
    Logger         *slog.Logger  // Default: slog.Default()
    BundlePath     string        // API path. Default: DefaultTOFUBundlePath ("/v1/ca/bootstrap")
}
```

- Use an `https://` URL. Without a port, 443 is used.
- `BundlePath` is appended to `ServerURL` as is, so `ServerURL` has no trailing slash.
- The host is a DNS name or an IPv4 address. An IPv6 literal is not supported.
- `ConnectTimeout` applies to the capture connection and, separately, to the bundle fetch.

## Go API

```go
import (
    "context"
    "fmt"

    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

// expectedPin is the pin from another channel, in lower-case hex.
bootstrapper, err := truststrap.NewTOFUBootstrapper(&truststrap.TOFUConfig{
    ServerURL: "https://kms.example.com:8443",
    PinStore:  store, // your durable PinStore
    ConfirmFunc: func(ctx context.Context, pin *truststrap.Pin) error {
        if pin.SPKISHA256 != expectedPin {
            return fmt.Errorf("unexpected pin for %s:%d", pin.Host, pin.Port)
        }
        return nil
    },
})
if err != nil {
    return err
}
defer bootstrapper.Close()

resp, err := bootstrapper.FetchCABundle(ctx, nil)
if err != nil {
    return err
}
fmt.Printf("Fetched %d certificates\n", len(resp.Certificates))
```

`ConfirmFunc` runs only for a new pin, not when a stored pin is used. `SPKISHA256` is 64 lower-case hex characters.

To run TOFU through `AutoFetch`, set `AutoConfig.TOFU` and include `MethodTOFU` in `MethodOrder`. See [AutoBootstrapper: engineering](../auto-bootstrap/engineering.md#configuration).

### Filters and response

`FetchCABundle` takes the same `CABundleRequest` as every other method. The filters are sent to the server, which applies them; the client does not filter the response. The client reads at most 1 MB of the body and does not report a cut.

`BundlePEM` is the body as received. `Certificates` holds the DER bytes of each `CERTIFICATE` block that parses; a block that does not parse is skipped with a warning. A body with no valid certificate is not an error, so check that `Certificates` is not empty.

For what the server must provide, see [Server Endpoint](../direct-https/engineering.md#server-endpoint).

## Pin Storage

```go
type PinStore interface {
    Get(ctx context.Context, host string, port int) (*Pin, error)
    Put(ctx context.Context, pin *Pin) error
    Delete(ctx context.Context, host string, port int) error
    List(ctx context.Context) ([]*Pin, error)
}
```

An implementation must:

- be safe for concurrent use;
- return `PinNotFoundError` from `Get` when it has no pin. Return it as a value, not a pointer; wrapping it is allowed. Any other error stops the fetch;
- never return a nil pin with a nil error from `Get`. The client would panic;
- return `NilPinError` or `InvalidPinError` from `Put` for a nil or malformed pin;
- return nil from `Delete` when there is no pin to delete.

Keep pins in durable storage. Share the store between processes that must agree on the server's key.

### `Pin`

| Field | JSON name | Content |
|---|---|---|
| `Host` | `host` | Host from `ServerURL` |
| `Port` | `port` | Port from `ServerURL`, or 443 |
| `SPKISHA256` | `spki_sha256` | SHA-256 of the leaf certificate's SubjectPublicKeyInfo, in hex |
| `CertFingerprint` | `cert_fingerprint` | Fingerprint of the leaf certificate. For information only; it is not checked. |
| `FirstSeen` | `first_seen` | Time of capture |
| `Source` | `source` | `tofu` |

### `MemoryPinStore`

`NewMemoryPinStore` returns a store that keeps pins in memory for the life of the process. It suits tests and short-lived processes. `Put` checks the host, the port range and the pin format, and stores the pin in lower case.

The host is used as given. `kms.example.com` and `KMS.example.com` are two entries.

### Replacing a pin

A fetch that finds a stored pin never replaces it. Two first uses at the same time can each store a pin; in `MemoryPinStore` the last `Put` wins.

After you have checked that a key change is genuine, delete the pin:

```go
if err := store.Delete(ctx, "kms.example.com", 8443); err != nil {
    return err
}
```

The next `FetchCABundle` captures a new pin and calls `ConfirmFunc` again.

## Errors

| Error | Returned when |
|---|---|
| `ErrInvalidConfig` | The configuration is nil, or `ServerURL` is empty or not usable. |
| `TOFUPinStoreRequiredError` | `PinStore` is nil. |
| `TOFUCaptureFailedError` | The capture connection failed, or its certificate did not parse. `Err` holds the cause. |
| `TOFURejectedError` | `ConfirmFunc` returned an error. `Pin` holds the rejected pin and `Err` the cause. |
| `ErrFetchFailed` | The pin store returned an error, or the bundle fetch failed. The cause is wrapped. |
| `NilPinError`, `InvalidPinError` | `MemoryPinStore.Put` was given a nil or malformed pin. During a fetch, an error from `Put` is wrapped in `ErrFetchFailed`. |

`TOFUCaptureFailedError` and `TOFURejectedError` do not match `ErrFetchFailed`. Test for them with `errors.As` from the standard `errors` package:

```go
var rejected truststrap.TOFURejectedError
if errors.As(err, &rejected) {
    fmt.Printf("pin %s was rejected\n", rejected.Pin.SPKISHA256)
}
```

When TOFU runs through `AutoFetch`, look for these errors in `AggregateError.Attempts`. See [Error Aggregation](../auto-bootstrap/engineering.md#error-aggregation).

## Tests

`pkg/truststrap/tofu_test.go` and `pkg/truststrap/pinstore_test.go`.
