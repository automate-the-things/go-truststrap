# Bootstrap Server: Engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [cli.md](cli.md), [user.md](user.md). Code: `pkg/bootstrapserver`.

How to embed the bootstrap server in a Go program. The package offers a complete
server, and its HTTP handler alone for a program that already has a TLS server.

## `BundleProvider`

The server gets its CA bundle from an interface with one method, defined in
`pkg/truststrap`:

```go
type BundleProvider interface {
    CABundle() ([]byte, error)
}
```

Any type with that method satisfies it, so a service that already produces a CA
bundle can be passed directly. To serve a file:

```go
type fileProvider struct{ path string }

func (p fileProvider) CABundle() ([]byte, error) { return os.ReadFile(p.path) }
```

Contract:

- The server calls `CABundle` once per bundle request and caches nothing.
- Each connection has its own goroutine, so `CABundle` must be safe for
  concurrent use.
- The result is PEM. Only the certificates in it are sent, encoded again. Blocks
  that are not `CERTIFICATE` never leave the process. A certificate that does not
  parse fails the request.
- Text around the blocks, such as a comment, is accepted and not sent. A block of
  any type that is cut off or damaged fails the request, and so does text that
  holds the start of a PEM `BEGIN` or `END` line.
- The server applies the client's store type and algorithm filters after
  `CABundle` returns.
- The response may be at most `spkipin.MaxResponseSize` (1 MiB). A larger one is
  an error for that request, not a shortened bundle.

`LoadBundle` runs the same checks on a provider. Call it at startup to find a
bundle that cannot be served before a client does.

## Running the server

```go
import "github.com/jeremyhahn/go-truststrap/pkg/bootstrapserver"

server, err := bootstrapserver.New(&bootstrapserver.Config{
    ListenAddr:     ":8443",
    Certificate:    cert, // tls.Certificate
    BundleProvider: fileProvider{path: "/etc/ssl/ca-bundle.pem"},
})
if err != nil {
    return err
}
if err := server.Start(); err != nil {
    return err
}
// ...
if err := server.Stop(stopCtx); err != nil {
    return err
}
```

- `Certificate.PrivateKey` is a `crypto.Signer`, so the key may stay in a TPM or
  an HSM. `New` refuses a key that is not the certificate's.
- `ClientPin` turns on the two-sided form of
  [SPKI pinning](../spki-pinning/architecture.md): the server refuses, inside the
  handshake, every client whose key is not the pin. Empty means that every client
  is served.
- `KeyExchangeGroups` limits the TLS key-exchange groups. Empty means the
  standard library's default, which puts hybrid post-quantum groups first.
- `Start` returns when the server is listening. `Addr` then gives the address.
  To find out first that the address is free, call `Listen`: it binds and serves
  nothing until `Start`. `Stop` gives the address back.
- A server runs once. A second `Start` returns `ErrAlreadyStarted`.
- `Stop` waits for open connections until its context ends. A nil error means
  that no connection uses the private key any more. Do not destroy the key after
  an error that matches `ErrShutdownIncomplete`.

The server accepts TLS 1.3 only and refuses an older version.

## Limits

`New` applies these defaults to its own copy of the `Config`:

| Field | Default | Notes |
|-------|---------|-------|
| `ListenAddr` | `:8443` | |
| `BundlePath` | `/v1/ca/bootstrap` | |
| `MaxConnections` | 100 | Above 10000, `New` returns `ErrInvalidConfig`. |
| `ReadTimeout`, `WriteTimeout` | 10 s | |
| `RateLimit`, `RateBurst` | 10 per second, 20 | Per client IP address, counted per connection. |

A connection over the connection limit or the rate limit is closed before the
server reads from it. A connection carries one request. `truststrap serve` sets
only the listen address and the connection limit.

## The endpoint

`NewHandler` returns the `http.Handler` that the server uses. A program with its
own TLS server mounts it there; that server then decides the TLS version, the
client authentication and the limits.

`GET /v1/ca/bootstrap` returns the bundle as `application/pem-certificate-chain`.

| Query parameter | Values, in any case |
|-----------------|---------------------|
| `store_type` | `root`, `intermediate`, `leaf`, `end-entity` |
| `algorithm` | `RSA`, `ECDSA`, `Ed25519`, `DSA` |

The filters select the same certificates as for the
[embedded method](../embedded/engineering.md#filters), but the server ignores
case and refuses an unknown value, which there matches nothing.

| Status | Meaning |
|--------|---------|
| 200 | The bundle |
| 400 | The query does not parse, a filter value is unknown or empty, or a filter is given twice |
| 404 | The path is unknown, or no certificate matches the filters |
| 405 | The method is not `GET` or `HEAD` |
| 500 | The provider failed, or its bundle is empty, malformed or too large. The cause is in the server's log only. |

## Errors

Errors are of type `*bootstrapserver.Error`, which wraps one of these and the
cause:

| Error | Returned when |
|-------|---------------|
| `ErrInvalidConfig` | A field is missing or out of range, or the certificate cannot be used |
| `ErrListen` | The address cannot be bound |
| `ErrAlreadyStarted`, `ErrNotStarted` | `Start` or `Stop` is called out of order |
| `ErrShutdownIncomplete` | `Stop` gave up with connections still open |
| `ErrBundleUnavailable` | The provider failed, or its data does not parse or holds a broken PEM block |
| `ErrBundleEmpty` | There is no certificate to serve |
| `ErrBundleTooLarge` | The bundle is over 1 MiB |
