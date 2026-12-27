# SPKI pinning bootstrap: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [cli.md](cli.md), [user.md](user.md). Code: `pkg/spkipin`, `pkg/truststrap/spki.go`.

Two layers offer this method. `spkipin.Client` returns the PEM bytes. `truststrap.SPKIBootstrapper` wraps it behind the `Bootstrapper` interface that every method implements.

## Configuration

`truststrap.SPKIConfig` and `spkipin.ClientConfig` have the same fields:

```go
type SPKIConfig struct {
    ServerURL      string        // Base URL (e.g., "https://kms.example.com:8443"). Required.
    SPKIPin        string        // The server's pin under any hash, e.g. "SHA-384:ab12...". Set this or SPKIPinSHA256.
    SPKIPinSHA256  string        // The server's pin under SHA-256 (64 hex chars).
    AllowedHashes  []spkipin.Hash // The hashes the pin may be under. Default: all of spkipin.Hashes()
    ConnectTimeout time.Duration // Timeout for the whole HTTP request. Default: 10s
    Logger         *slog.Logger  // Default: slog.Default()
    BundlePath     string        // API path. Default: spkipin.CABundlePath ("/v1/ca/bootstrap")

    Certificate       *tls.Certificate // The client's own certificate and key. Set: two-sided form. Nil: one-sided.
    KeyExchangeGroups []tls.CurveID    // Default: the standard library's, hybrid post-quantum groups first
}
```

- `BundlePath` is appended to `ServerURL` as is, so `ServerURL` has no trailing slash.
- Exactly one of the two pin fields is set. Both is `ErrAmbiguousPin`.
- The digest may be upper or lower case. The hash name is matched exactly.
- `AllowedHashes` holds for both fields: a list without `spkipin.SHA256` refuses `SPKIPinSHA256`.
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

### The Two-Sided Form

Set `Certificate` in either configuration. It is a `tls.Certificate`, whose `PrivateKey` is any `crypto.Signer`, so the key may stay in hardware or in locked memory:

```go
clientCert, err := tls.LoadX509KeyPair("client.crt", "client.key")
if err != nil {
    return err
}
bootstrapper, err := truststrap.NewSPKIBootstrapper(&truststrap.SPKIConfig{
    ServerURL:     "https://kms.example.com:8443",
    SPKIPinSHA256: serverPinHex,
    Certificate:   &clientCert,
})
```

On the server, set `ClientPin` in [`bootstrapserver.Config`](../bootstrap-server/engineering.md#running-the-server).

### Filter Parameters

**Store type**: `"root"`, `"intermediate"`, `"leaf"`, `"end-entity"`, or `""` (all)

**Algorithm**: `"RSA"`, `"ECDSA"`, `"Ed25519"`, `"DSA"`, `"ML-DSA"`, or `""` (all)

Non-empty values are sent as the query parameters `store_type` and `algorithm`. The server applies them; the client neither validates the values nor filters the response. This project's server ignores case, and answers an unknown value or a filter that matches nothing with an error status, which the client returns as a `*ServerError`.

### Computing a Pin

```go
// From an x509.Certificate
pin := spkipin.ComputeSPKIPin(cert)
fmt.Println(pin) // 64-char hex string, SHA-256

// Under a named hash
stated, err := spkipin.ComputePin(cert, spkipin.SHA384)
fmt.Println(stated) // SHA-384:<96 hex chars>
```

`spkipin.Hashes` lists the hashes, and `spkipin.ParseHash` turns a name from a flag or a file into one.

### Verifying a Pin

```go
// certs is the list the peer presented, its own certificate first.
err := spkipin.VerifySPKIPin(certs, expectedPin)

// The same, limited to two hashes
err = spkipin.VerifySPKIPin(certs, expectedPin, spkipin.SHA384, spkipin.SHA512)
```

To verify more than once, parse the pin with `spkipin.ParsePin` and call its `Verify`.

Only the first certificate counts.

### TLS Configurations

For your own connections, the package builds a `*tls.Config` for each role:

| Constructor | Role |
|---|---|
| `NewPinnedTLSConfig(pin, groups...)` | Client, one-sided |
| `NewServerTLSConfig(cert, groups...)` | Server, one-sided. It asks for no client certificate |
| `NewMutualClientTLSConfig(&MutualConfig{...})` | Client, two-sided |
| `NewMutualServerTLSConfig(&MutualConfig{...})` | Server, two-sided |

```go
serverConfig, err := spkipin.NewMutualServerTLSConfig(&spkipin.MutualConfig{
    Certificate: serverCert,
    PeerPin:     clientPinHex,
})
```

`MutualConfig.AllowedHashes` limits the hashes of `PeerPin`. For `NewPinnedTLSConfig`, parse the pin with `ParsePin` and a list first, and pass the result's `String`.

`groups` and `MutualConfig.KeyExchangeGroups` limit the key-exchange groups. Empty means the standard library's default.

All four require TLS 1.3 and disable session tickets. Those that check a pin do it in `VerifyConnection`, and the client ones also set `InsecureSkipVerify`. If you modify a configuration, keep those settings.

A client that the server refuses gets the error from its first read, not from `Handshake`; see [architecture](architecture.md#when-a-refused-client-finds-out).

### Binding Data to a Session

```go
value, err := spkipin.Exporter(conn.ConnectionState()) // conn is a *tls.Conn
```

`Exporter` returns the 32-byte (`ExporterSize`) `tls-exporter` value of RFC 9266. It is equal on both ends of one session and differs between sessions. The handshake must be complete.

### Trust on First Use

`TOFUConfig.PinHash` selects the hash of a captured pin, SHA-256 by default, and `TOFUConfig.AllowedHashes` limits the hashes of a pin, captured or stored. `NewTOFUBootstrapper` refuses a `PinHash` outside the list.

A `Pin` record holds a SHA-256 pin in `SPKISHA256` (`spki_sha256` in JSON) and a pin under another hash in `SPKIPin` (`spki_pin`). `Pin.SPKI` returns the one that is set. A `PinStore` of your own must keep both fields.

## Errors

Errors in `pkg/spkipin`:

| Error | Returned when |
|---|---|
| `ErrNoPinConfigured` | The pin is empty, or `NewClient` gets a nil configuration. |
| `ErrUnknownHash` | A pin, or a list of hashes, names a hash that is not in `Hashes`. The error is an `*UnknownHashError`. |
| `ErrHashNotAllowed` | The pin's hash is not in the caller's list. The error is a `*HashNotAllowedError`, which names the hash and the list. |
| `ErrAmbiguousPin` | `SPKIPin` and `SPKIPinSHA256` are both set. |
| `ErrInvalidPinFormat` | The digest is not hex, or not of the length that its hash gives. The error is a `*PinFormatError`. |
| `ErrNoCertificates` | The peer presented no certificate. |
| `ErrSPKIPinMismatch` | The peer's key is not the pin. The error is a `*PinMismatchError`, which holds both pins. |
| `ErrInvalidCertificate` | This side's own certificate cannot be used, or its private key does not belong to it. |
| `ErrFetchFailed` | `ServerURL` is empty, or the fetch fails. The cause is wrapped. |
| `*ServerError` | The status is not 200. It holds the status code and the start of the server's message. |
| `ErrEmptyResponse` | The response body is empty. |
| `ErrResponseTooLarge` | The response body is over `MaxResponseSize`. |
| `ErrExporterUnavailable` | The session is not a complete TLS 1.3 session. |

`SPKIBootstrapper` wraps these: construction errors match `truststrap.ErrInvalidConfig`, and fetch errors match `truststrap.ErrFetchFailed`.

## Kotlin SDK

The SDK in `sdk/kotlin` has the same two forms. Set `clientIdentity` for the two-sided one:

```kotlin
val config = SPKIConfig(
    serverUrl = "https://kms.example.com:8443",
    spkiPinSha256 = serverPinHex,
    clientIdentity = ClientIdentity.fromPem(certificatePem, privateKeyPem),
)
```

- `spkiPin` takes a pin under any `PinHash`; set it or `spkiPinSha256`. `allowedHashes` limits the hashes, and empty means all of them. A refused pin is an `UnknownPinHashException`, a `PinHashNotAllowedException` or a `PinFormatException`, each a `ConfigException`.
- `PinnedTls.spkiPin` computes a pin, and `PinnedTls.socketFactory` gives a pinned socket factory for your own connections.
- `TlsExporter.channelBinding` returns the RFC 9266 value. The platform must offer it: Java 25 or later, or Android API level 31 or later. Elsewhere it throws `ExporterUnavailableException`.
- It accepts `https://` URLs and TLS 1.3 only.
