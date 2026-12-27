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
    SPKIPinSHA256  string        // Hex-encoded SHA-256 of the server's SPKI (64 chars). Required.
    ConnectTimeout time.Duration // Timeout for the whole HTTP request, and for the connect and the handshake. Default: 10s
    Logger         *slog.Logger  // Default: slog.Default()
    BundlePath     string        // API path. Default: spkipin.CABundlePath ("/v1/ca/bootstrap")

    Certificate       *tls.Certificate // The client's own certificate and key. Set: two-sided form. Nil: one-sided.
    KeyExchangeGroups []tls.CurveID    // Default: the standard library's, hybrid post-quantum groups first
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

### The Two-Sided Form

Set `Certificate` in either configuration. It is a `tls.Certificate`, whose `PrivateKey` is any `crypto.Signer`, so the key may stay in hardware. A signer that only stores the key in locked memory still makes a parsed copy in ordinary memory while it signs with the standard library.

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

Call `Close` before you release or destroy the private key. It ends every handshake that a cancelled or timed-out fetch left running and waits for it, so nothing uses the key after it returns. A later fetch with a client certificate fails with an error that wraps `net.ErrClosed`.

On the server, set `ClientPin` in [`bootstrapserver.Config`](../bootstrap-server/engineering.md#running-the-server).

### Filter Parameters

**Store type**: `"root"`, `"intermediate"`, `"leaf"`, `"end-entity"`, or `""` (all)

**Algorithm**: `"RSA"`, `"ECDSA"`, `"Ed25519"`, `"DSA"`, or `""` (all)

Non-empty values are sent as the query parameters `store_type` and `algorithm`. The server applies them; the client neither validates the values nor filters the response. This project's server ignores case, and answers an unknown value or a filter that matches nothing with an error status, which the client returns as a `*ServerError`.

### Computing a Pin

```go
// From an x509.Certificate
pin := spkipin.ComputeSPKIPin(cert)
fmt.Println(pin) // 64-char hex string
```

### Verifying a Pin

```go
// certs is the list the peer presented, its own certificate first.
err := spkipin.VerifySPKIPin(certs, expectedPin)
```

Only the first certificate counts. `VerifySPKIPin` does not validate the format of the pin. The constructors do.

### TLS Configurations

For your own connections, the package has a constructor for each role. The two-sided client is a dialer, and the others are a `*tls.Config`:

| Constructor | Role |
|---|---|
| `NewPinnedTLSConfig(pin, groups...)` | Client, one-sided |
| `NewServerTLSConfig(cert, groups...)` | Server, one-sided. It asks for no client certificate |
| `NewMutualDialer(&MutualConfig{...})` | Client, two-sided. It gives a `*MutualDialer` |
| `NewMutualServerTLSConfig(&MutualConfig{...})` | Server, two-sided |

```go
serverConfig, err := spkipin.NewMutualServerTLSConfig(&spkipin.MutualConfig{
    Certificate: serverCert,
    PeerPin:     clientPinHex,
})
```

```go
dialer, err := spkipin.NewMutualDialer(&spkipin.MutualConfig{
    Certificate: clientCert,
    PeerPin:     serverPinHex,
})
conn, err := dialer.DialContext(ctx, "tcp", "kms.example.com:8443")
```

A server that has the pinned key but does not ask for the client's certificate runs the one-sided form. The dialer refuses it with `ErrClientCertificateNotRequested` and closes the connection. A `*tls.Config` cannot make this check, so the dialer performs the handshake itself: `DialContext` opens the connection, and `Handshake` runs over one you have.

`NewHTTPSClient(&http.Transport{TLSClientConfig: config}, timeout)` gives an HTTP client that refuses every request that is not for an `https://` URL, and every redirect. It limits the connect and the handshake to `timeout` each, or to 10 seconds if `timeout` is zero, unless the transport sets its own `DialContext` or `TLSHandshakeTimeout`. A request that fails or is cancelled ends the connection that was being made for it.

For the two-sided form, give the transport `DialTLSContext: dialer.DialContext` instead. Those two limits do not apply to it, so bound the dial's context yourself. A cancelled dial can still be signing when the request returns, so wait for it before you release the private key. `spkipin.Client` does both.

`groups` and `MutualConfig.KeyExchangeGroups` limit the key-exchange groups. Empty means the standard library's default.

All four require TLS 1.3 and disable session tickets. The configurations that check a pin do it in `VerifyConnection`, and the client one also sets `InsecureSkipVerify`. If you modify a configuration, keep those settings.

A client that the server refuses gets the error from its first read, not from `Handshake`; see [architecture](architecture.md#when-a-refused-client-finds-out).

### Binding Data to a Session

```go
value, err := spkipin.Exporter(conn.ConnectionState()) // conn is a *tls.Conn
```

`Exporter` returns the 32-byte (`ExporterSize`) `tls-exporter` value of RFC 9266. It is equal on both ends of one session and differs between sessions. The handshake must be complete.

## Errors

Errors in `pkg/spkipin`:

| Error | Returned when |
|---|---|
| `ErrNoPinConfigured` | The pin is empty, or `NewClient` gets a nil configuration. |
| `ErrInvalidPinFormat` | The pin is not 64 hex characters. |
| `ErrNoCertificates` | The peer presented no certificate. |
| `ErrSPKIPinMismatch` | The peer's key is not the pin. The error is a `*PinMismatchError`, which holds both pins. |
| `ErrInvalidCertificate` | This side's own certificate cannot be used, or its private key does not belong to it. |
| `ErrClientCertificateNotRequested` | The client has a certificate, and the server did not ask for it. Nothing was sent. |
| `ErrFetchFailed` | `ServerURL` is empty, or the fetch fails. The cause is wrapped. |
| `ErrInsecureURL` | The URL is not `https://`. Nothing was sent. |
| `ErrRedirect` | The server answered with a redirect. Nothing was sent to its destination. |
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

- `ClientIdentity.fromPem` takes one or more certificates and exactly one PKCS#8 key. A PEM block that is cut off or damaged is a `ConfigException`.
- `PinnedTls.spkiPin` computes a pin, and `PinnedTls.socketFactory` gives a one-sided pinned socket factory for your own connections. `PinnedTls.connect` opens a two-sided session.
- With an identity, a server that does not ask for the client's certificate is refused with a `ClientCertificateNotRequestedException`.
- `TlsExporter.channelBinding` returns the RFC 9266 value. The platform must offer it: Java 25 or later, or Android API level 31 or later. Elsewhere it throws `ExporterUnavailableException`.
- It accepts `https://` URLs and TLS 1.3 only.
- A redirect is refused with a `RedirectRefusedException`, and nothing is sent to its destination.
