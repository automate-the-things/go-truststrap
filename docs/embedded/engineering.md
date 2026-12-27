# Embedded bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [documentation index](../README.md). Code: `pkg/truststrap/embedded.go`.

`EmbeddedBootstrapper` returns a CA bundle from a provider in the same process. It opens no connection. Use it when the key management system is linked into your program, so that your code can use the same `Bootstrapper` interface as for a remote server.

It does not authenticate the bundle: the result is as trustworthy as the provider. It is not an [AutoBootstrapper](../auto-bootstrap/architecture.md) method, and the CLI does not offer it.

## Go API

The provider implements one method. The package defines the interface:

```go
type BundleProvider interface {
    CABundle() ([]byte, error)
}
```

It returns PEM data. A provider written for the [bootstrap server](../bootstrap-server/engineering.md#bundleprovider) has the same method and works here too.

```go
import (
    "fmt"
    "os"

    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

type fileProvider struct{ path string }

func (p fileProvider) CABundle() ([]byte, error) { return os.ReadFile(p.path) }
```

Then, inside a function that has a `ctx` and returns an error:

```go
bootstrapper, err := truststrap.NewEmbeddedBootstrapper(fileProvider{path: "ca-bundle.pem"})
if err != nil {
    return err
}
defer bootstrapper.Close()

resp, err := bootstrapper.FetchCABundle(ctx, &truststrap.CABundleRequest{
    StoreType: "root",
})
if err != nil {
    return err
}
fmt.Printf("Fetched %d certificates\n", len(resp.Certificates))
```

- Each `FetchCABundle` call calls the provider. Nothing is cached.
- The context is not used, because `CABundle` does not take one. Cancelling it does not stop the provider.
- A nil request applies no filter.
- `Close` does nothing.

## Filters

The client applies the filters itself. Both must match when both are set.

| `StoreType` (any case) | Certificates returned |
|---|---|
| `root` | CA certificates whose signature verifies with their own key |
| `intermediate` | All other CA certificates |
| `leaf`, `end-entity` | Certificates that are not CA certificates |

The self-signature check is `CheckSignatureFrom` of `crypto/x509`. It rejects SHA-1 signatures, and certificates whose key usage extension does not allow certificate signing. A self-signed CA certificate of either kind counts as `intermediate`.

`Algorithm` is the public key algorithm: `RSA`, `ECDSA`, `Ed25519` or `DSA`. It is case-sensitive. An unknown value in either field matches nothing. There is no value for ML-DSA: to get certificates with ML-DSA keys, leave `Algorithm` empty.

## Response

- Without a filter, `BundlePEM` is the provider's data unchanged. With a filter, it is re-encoded from the matching certificates.
- `Certificates` holds the DER data of each `CERTIFICATE` block. Other PEM blocks are not added to it.
- `ContentType` is always `application/pem-certificate-chain`.
- An empty bundle, or a filter that matches nothing, is not an error. Check that `Certificates` is not empty.

## Errors

| Error | Returned when |
|---|---|
| `ErrBundlerNil` | The provider is a nil interface value. A nil pointer of your own type is not detected. |
| `ErrFetchFailed` | The provider returned an error, or a `CERTIFICATE` block did not parse. The cause is wrapped. |

One malformed certificate fails the whole call. DANE, SPKI pinning, Direct HTTPS and TOFU skip it instead.

## Tests

`pkg/truststrap/embedded_test.go`.
