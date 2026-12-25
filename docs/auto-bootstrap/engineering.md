# AutoBootstrapper: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [cli.md](cli.md). Code: `pkg/truststrap/auto.go`, `pkg/truststrap/method.go`.

## Configuration

Only methods with a non-nil configuration are attempted:

```go
type AutoConfig struct {
    // MethodOrder overrides the priority order. Default: DefaultMethodOrder.
    // Each element is one of MethodDANE, MethodNoise, MethodSPKI,
    // MethodDirect, MethodTOFU ("dane", "noise", "spki", "direct", "tofu").
    MethodOrder []Method

    // PerMethodTimeout bounds each attempt. Default: 15s.
    PerMethodTimeout time.Duration

    // Method configurations (nil = skip)
    DANE   *DANEConfig
    Noise  *NoiseConfig
    SPKI   *SPKIConfig
    Direct *DirectConfig

    // TOFU is opt-in: used only when MethodTOFU is also in MethodOrder.
    TOFU *TOFUConfig

    // Logger defaults to slog.Default().
    Logger *slog.Logger
}
```

- `DefaultMethodOrder` is `MethodDANE`, `MethodNoise`, `MethodSPKI`, `MethodDirect`. `MethodTOFU` is not in it.
- A name in `MethodOrder` that is unknown or has no configuration is skipped with a debug log entry.
- `PerMethodTimeout` does not extend a method's own timeouts. For example, the SPKI and Direct requests end after their `ConnectTimeout` (default 10s) even when `PerMethodTimeout` is longer.
- `DANEConfig` needs `DNSServer` or `Resolver`. With neither, the DANE attempt fails with `ErrDNSLookupFailed` and the next method runs.
- `TOFUConfig` requires `ServerURL` and `PinStore`. `ConfirmFunc` is optional; without it, a new pin is accepted automatically and logged as a warning.

The Noise arm is the same `NoiseConfig` the standalone bootstrapper takes, so it inherits that method's suite selection: pin `ServerP256StaticKey` and the arm offers the approved `TSBOOT1_P256_AESGCM_SHA256` suite wherever X25519 is unavailable, instead of failing the attempt. See [Noise engineering](../noise/engineering.md) and [FIPS 140-3 mode](../fips/architecture.md).

## Go API

```go
import (
    "fmt"

    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    DANE: &truststrap.DANEConfig{
        // Hostname and Port for the TLSA lookup are taken from ServerURL.
        ServerURL: "https://kms.example.com:8443",
        DNSServer: "192.0.2.53:53", // DNSServer or Resolver is needed
    },
    Noise: &truststrap.NoiseConfig{
        ServerAddr:      "kms.example.com:8445",
        ServerStaticKey: serverPubKeyHex, // hex-encoded 32-byte key
    },
    SPKI: &truststrap.SPKIConfig{
        ServerURL:     "https://kms.example.com:8443",
        SPKIPinSHA256: spkiPinHex, // 64 hex characters
    },
    Direct: &truststrap.DirectConfig{
        ServerURL: "https://kms.example.com:8443",
    },
})
if err != nil {
    return err
}

fmt.Printf("Fetched %d bytes via auto-bootstrap\n", len(resp.BundlePEM))
```

`AutoFetch` fetches all certificates. To filter, build the bootstrapper with `NewAutoBootstrapper` and call `FetchCABundle` with a `CABundleRequest`.

`Close` on an `AutoBootstrapper` does nothing, because each attempt creates and closes its own bootstrapper.

### Custom Priority Order

```go
resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    Noise:       noiseConfig, // *truststrap.NoiseConfig
    SPKI:        spkiConfig,  // *truststrap.SPKIConfig
    MethodOrder: []truststrap.Method{truststrap.MethodSPKI, truststrap.MethodNoise}, // Try SPKI first
})
```

## Error Aggregation

| Error | Returned when |
|---|---|
| `ErrInvalidConfig` | The `AutoConfig` is nil. |
| `ErrNoMethodsConfigured` | No method in the order has a configuration. |
| `*AggregateError` | Every attempted method failed. |
| `ErrAllMethodsFailed` wrapping the context's error | The context ended before the next attempt could start. This is not an `*AggregateError`, and the earlier failures are only in the log. |

A mistake in one method's configuration does not fail the constructor. It is recorded as that method's failed attempt, and the next method runs.

`FetchCABundle` and `AutoFetch` return `AggregateError` as a pointer. Its `Unwrap` gives only `ErrAllMethodsFailed`, so `errors.Is` and `errors.As` on the returned error do not reach the individual causes. Read them from `Attempts`:

```go
var agg *truststrap.AggregateError
if errors.As(err, &agg) {
    for _, attempt := range agg.Attempts {
        // errors.Is and errors.As work on attempt.Err.
        slog.Error("bootstrap method failed", "method", attempt.Method, "error", attempt.Err)
    }
}
```

The package also exports `ErrMethodSkipped`, but nothing returns it. A skipped method does not appear in `Attempts`.

## Log Events

The logger carries `component=auto_bootstrapper`.

| Level | Message | Attributes |
|---|---|---|
| Debug | `skipping unconfigured method` | `method` |
| Info | `attempting bootstrap method` | `method` |
| Info | `bootstrap succeeded` | `method` |
| Warn | `bootstrap method failed` | `method`, `error` |
