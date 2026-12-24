# Noise Bootstrap: Engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

How to use the Noise bootstrap method from Go, and what the code guarantees.
The design is in [architecture.md](architecture.md) and the commands in
[cli.md](cli.md).

| Package | Use it for |
|---|---|
| `pkg/truststrap` | `NoiseBootstrapper`: fetch a bundle with hex keys |
| `pkg/noiseproto/bootstrap` | The server, and the client under the facade |
| `pkg/noiseproto` | Curve25519 static keys, and Noise sessions of your own |

## Configuration

### Server

```go
type ServerConfig struct {
    ListenAddr     string                // TCP bind address (default: ":8445")
    StaticKey      *noiseproto.StaticKey // Curve25519 key pair, scalar in protected memory
    P256StaticKey  *p256proto.StaticKey // P-256 responder key for the approved suite
    CABundler      BundleProvider        // Provides the CA certificate bundle
    MaxConnections int                   // Concurrent connection limit (default: 100)
    ReadTimeout    time.Duration         // Per-frame read deadline (default: 10s)
    WriteTimeout   time.Duration         // Per-frame write deadline (default: 10s)
    RateLimit      float64               // Per-IP requests per second (default: 10)
    RateBurst      int                   // Per-IP burst size (default: 20)
    Logger         *slog.Logger          // Structured logger (optional)
}
```

At least one of `StaticKey` and `P256StaticKey` is required. The server borrows
both keys and never destroys them. A nil `Logger` uses `slog.Default()`. Limits
and their bounds are in
[server limits](../bootstrap-server/engineering.md#server-limits).

### Client

```go
type ClientConfig struct {
    ServerAddr          string        // Server TCP address (e.g., "kms.example.com:8445")
    ServerStaticKey     []byte        // Server's 32-byte Curve25519 public key (Noise suite)
    ServerP256StaticKey []byte        // Server's 65-byte uncompressed P-256 point (approved suite)
    Suite               byte          // 0x01 / 0x02; zero selects per policy
    ConnectTimeout      time.Duration // TCP dial; see below (default: 10s)
    OperationTimeout    time.Duration // Request/response deadline after the handshake (default: 10s)
    Logger              *slog.Logger  // Structured logger (optional)
}
```

At least one server key is required, and the client offers exactly one suite per
connection. The suite is chosen before dialing, so a selection that cannot run
fails without opening a connection. See the
[suite selection policy](../suite-negotiation/architecture.md#suite-selection-policy).

The two timeouts are fallbacks for a context without a deadline, with one
exception: `ConnectTimeout` always bounds the TCP dial. When the context has a
deadline, that deadline governs the handshake and the request.

### Facade

`truststrap.NoiseConfig` is the same configuration one layer up, with the keys
as hex so they can come straight from a provisioning file, and it delegates the
handshake to the client above rather than running one of its own:

```go
type NoiseConfig struct {
    ServerAddr          string        // Server TCP address
    ServerStaticKey     string        // Hex 32-byte Curve25519 public key (Noise suite)
    ServerP256StaticKey string        // Hex 65-byte uncompressed P-256 point (approved suite)
    Suite               byte          // truststrap.SuiteNoiseNK / SuiteP256AESGCM; zero selects per policy
    ConnectTimeout      time.Duration // TCP connect deadline (default: 10s)
    OperationTimeout    time.Duration // Whole-operation deadline (default: 30s)
    Logger              *slog.Logger  // Structured logger (optional)
}
```

- A key that is configured but malformed — wrong length, wrong point prefix, or
  a P-256 point that is not on the curve — and a `Suite` pinned without the key
  that suite needs, are refused by `NewNoiseBootstrapper` as a `NoiseConfigError`
  naming the field; it wraps `ErrInvalidConfig` and the parse cause, so
  `errors.Is(err, ErrInvalidConfig)` holds for every construction failure.
- Whether a suite is *available* is a property of the running process, so it is
  not decided at construction: a Noise-only configuration still constructs in a
  FIPS build and `FetchCABundle` reports `bootstrap.ErrFIPSUnsupported` through
  a `NoiseFetchError` that wraps `ErrFetchFailed` and names the failed stage.
  Availability is probed — the transport tries the X25519 path itself — so
  `-tags fips` and `GODEBUG=fips140=only` both refuse Noise while the permissive
  `GODEBUG=fips140=on` keeps it. An unavailable suite is skipped, never
  substituted for a suite the caller pinned. See
  [FIPS 140-3 mode](../fips/architecture.md).
- `AutoBootstrapper`'s Noise arm takes the same `NoiseConfig` and therefore the
  same selection.
- Each `FetchCABundle` owns the connection it opens and closes it before
  returning; one fetch runs at a time, and a concurrent call fails with
  `ErrAlreadyConnected`. `Close` ends the fetch in flight at whatever stage it
  is — dialing, in the handshake, or waiting on the response: it revokes the
  fetch's ownership, cancels its context and closes its connection, which ends
  a read blocked on a stalled peer without waiting out `OperationTimeout`, and
  that fetch reports `ErrClosed` (wrapped in `ErrFetchFailed`). Cancelling the
  caller's context interrupts the fetch the same way, and the fetch then
  reports the context's error. Either arrives as a `NoiseInterruptedError`
  whose `Reason` is `ErrClosed` or the context's error and whose `Err` is the
  transport's error, so `errors.Is` matches both. The transport's error is
  usually `bootstrap.ErrClientClosed`; it is `bootstrap.ErrConnectionFailed`
  when the dial was cancelled.
  The bootstrapper is reusable afterwards, and `Close` with nothing in flight
  is a no-op.
- A certificate in the response that is not valid base64 is skipped with a
  warning; the fetch continues.

## Go API

### Server

```go
import (
    "context"
    "fmt"
    "time"

    "github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
    "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
)

// Generate a server static key (do this once, persist the key).
// The private key is held in locked memory until Destroy is called.
key, err := noiseproto.GenerateStaticKey()
if err != nil {
    return err
}

// Start the bootstrap server. A Server is SINGLE-USE: it runs one
// Start-to-Stop lifetime, and a caller that needs to listen again builds a
// new Server.
server, err := bootstrap.NewServer(&bootstrap.ServerConfig{
    ListenAddr: ":8445",
    StaticKey:  key, // *noiseproto.StaticKey; the server borrows it, never destroys it
    CABundler:  myCABundler, // implements BundleProvider
})
if err != nil {
    key.Destroy()
    return err
}

if err := server.Start(); err != nil {
    key.Destroy()
    return err
}

// Distribute the public key to clients:
fmt.Printf("Server public key: %x\n", key.PublicBytes())

// ... serve until shutdown ...

// Stop reports the drain. Only a nil return proves every handshake worker
// exited, and only then is it safe to unmap the key's locked pages: on
// any error a worker may still be reading them, so the key is retained and
// process exit reclaims it.
stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()

if err := server.Stop(stopCtx); err != nil {
    return err // Keep the key mapped.
}
key.Destroy()
```

### Server lifecycle contract

- **`Start` succeeds at most once.** Every later call returns
  `ErrServerAlreadyStarted`, whether the server is running or already stopped.
  A `Start` that fails to bind installs nothing and does not consume the
  Server, so a caller may retry on another address.
- **`Stop`'s error decides whether the key may be destroyed.** `nil` means
  every handshake worker exited; `ErrShutdownIncomplete` means the drain
  deadline expired first and material those workers read — notably the static
  key's protected pages — must be retained rather than destroyed.
  `ErrServerNotStarted` is returned before `Start`, and is non-nil, so it is
  never mistaken for a drain.
- **`Stop` is safe to call concurrently and repeatedly.** The teardown runs
  once, but each caller waits under its own deadline, so a caller with a short
  deadline is never blocked behind a longer one. Two concurrent callers may
  see different outcomes because they asked different questions. Once the
  drain completes every later `Stop` reports `nil`.

### Client

```go
import (
    "fmt"

    "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
)

client, err := bootstrap.NewClient(&bootstrap.ClientConfig{
    ServerAddr:      "kms.example.com:8445",
    ServerStaticKey: serverPublicKeyBytes, // 32 bytes
})
if err != nil {
    return err
}
defer client.Close()

if err := client.Connect(ctx); err != nil {
    return err
}

resp, err := client.GetCABundle(ctx, "", "")
if err != nil {
    return err
}

fmt.Printf("CA bundle:\n%s\n", resp.BundlePEM)
```

The last two arguments of `GetCABundle` are the store type and algorithm
filters; see [Request format](#request-format). A connection serves one request.
For another, call `Close` and then `Connect` again.

`Close` may be called from any goroutine. It interrupts a handshake or a request
in flight, which then reports `ErrClientClosed`. It does not interrupt a dial:
the `Connect` in progress fails with `ErrClientClosed` once the dial succeeds. Cancel
the context to stop the dial itself. A request in flight honours the context's
deadline but not its cancellation; use `Close` for that. `Connect` works again
after `Close`.

### Key Management

```go
import (
    "github.com/jeremyhahn/go-enclave"

    "github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
)

// Generate a new key pair
key, err := noiseproto.GenerateStaticKey()
if err != nil {
    return err
}
defer key.Destroy()

// Encode to hex for storage. The destination is caller-owned and should be
// protected memory too: the hex form is as sensitive as the key itself.
allocator, err := enclave.ProcessAllocator()
if err != nil {
    return err
}
buf, err := allocator.NewSized(noiseproto.HexKeySize)
if err != nil {
    return err
}
defer buf.Destroy()
err = buf.WithBytes(func(hexKey []byte) error {
    if err := noiseproto.EncodeStaticKey(hexKey, key); err != nil {
        return err
    }
    // Decode from hex bytes, inside the same borrow
    restored, err := noiseproto.DecodeStaticKey(hexKey)
    if err != nil {
        return err
    }
    defer restored.Destroy()
    return nil
})
if err != nil {
    return err
}

// Load from raw private key bytes
loaded, err := noiseproto.LoadStaticKey(privateKeyBytes)
if err != nil {
    return err
}
defer loaded.Destroy()
```

The CLI's key file defaults are listed in [cli.md](cli.md#key-files). Storing a
P-256 key is covered in
[suite negotiation](../suite-negotiation/engineering.md#p-256-static-key-persistence).

### Private Key Memory Protection

`GenerateStaticKey`, `LoadStaticKey` and `DecodeStaticKey` place the private
scalar in a [go-enclave](https://github.com/jeremyhahn/go-enclave)
memory enclave, admitted against the process's locked-memory budget (`enclave.ProcessAllocator`, which
`cmd/truststrap` sizes at startup). A generated scalar is drawn straight into
the locked pages; a loaded or decoded one is copied or hex-decoded straight
into them. The pages are then frozen read-only. The key never passes through an
immutable Go string.

The scalar is never handed out as a slice that outlives a borrow.
`StaticKey.WithDHKey` lends it to a callback as a `noise.DHKey` whose `Private`
aliases the locked pages, holding the enclave's read lock for the whole call,
so `Destroy` or a shutdown sweep (`enclave.WipeAll`) waits for the callback
instead of unmapping pages under it. The public key is available as
`StaticKey.PublicBytes`. `SessionConfig.LocalStaticKey` and
`bootstrap.ServerConfig.StaticKey` both take a `*noiseproto.StaticKey`, so an
unprotected key pair cannot be configured.

Every secret the Noise path touches, and where it lives:

| Secret | Where it lives |
|---|---|
| Static private scalar (the `StaticKey` itself) | Locked, frozen go-enclave pages, for the key's whole lifetime |
| The `noise.DHKey` flynn/noise's `HandshakeState` retains | A slice **header** aliasing those same locked pages -- not a copy of the scalar. `Session` and the bootstrap server read through it only under a `WithDHKey` borrow, and the server drops the handshake state before its borrow ends |
| The scalar during each X25519 operation | **Ordinary heap.** `x/crypto/curve25519` delegates to `crypto/ecdh`, whose `NewPrivateKey` copies the scalar into a heap allocation that is never wiped and lives until the garbage collector reclaims it. One such copy per key agreement using the static key, and one when the public key is derived. No API lets a caller lock or wipe it. |
| Ephemeral private keys, DH outputs, chaining and cipher keys | **Ordinary heap**, inside flynn/noise's handshake and cipher states. When the handshake completes the state is dropped, not zeroed, and stays in memory until the garbage collector reclaims it |
| Hex-encoded key (key files) | Wherever the caller's buffer is; `cmd/truststrap` uses a go-enclave buffer |

So the Noise static key is held in locked memory **between** operations, but it
is **not** true that it never reaches the heap: each key agreement leaves one
unwiped heap copy behind. That is the residual of the `flynn/noise` path, which
this repository does not replace. The approved suite in `pkg/p256proto` keeps its scalar in a single long-lived
`crypto/ecdh` key instead of making a copy per handshake -- see
[approved handshake](../approved-handshake/engineering.md#protected-memory).

Consequences for callers:

- Every `StaticKey` must be released with `Destroy`, which zeroizes the scalar
  and returns its locked pages to the process budget. A `Session` never
  destroys a caller-supplied key; `Session.Destroy` releases only a key the
  session generated for itself. `Session.Destroy` is terminal either way: a
  destroyed session returns `ErrSessionDestroyed` from `InitHandshake` and
  `HandshakeMessage`, and `ErrSessionNotReady` from `Encrypt`, `Decrypt` and
  `ChannelBinding`. Do not destroy a key while a `Session` is part
  way through a handshake with it.
- A session whose pattern gives it no static key -- the NK initiator -- has no
  key generated for it at all.
- A key destroyed or wiped while still configured fails each handshake that
  needs it with an error wrapping `noiseproto.ErrProtectedMemory` and
  `enclave.ErrEnclaveDestroyed`. On the bootstrap server that fails **that one
  connection** and the server keeps serving.
- Locked memory is a finite per-process resource (`RLIMIT_MEMLOCK` on Unix).
  An exhausted budget is a returned error (`ErrProtectedMemory` wrapping
  `enclave.ErrBudgetExhausted` or `enclave.ErrLockedMemoryUnavailable`), never a
  process-wide purge. With the Noise suite the server allocates no locked
  memory per connection: the only allocation is the static key, made once by
  its owner. The P-256 suite allocates its key schedule and transport keys for
  each handshake.
  See [sizing locked memory](../bootstrap-server/engineering.md#sizing-locked-memory).

### Sessions

`noiseproto.Session` runs a Noise handshake over a transport that you supply. It supports the patterns `noise.HandshakeNK` and `noise.HandshakeXX` from `github.com/flynn/noise`. Most programs use the client and server above instead.

```go
import (
    "errors"

    "github.com/flynn/noise"

    "github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
)

// roundTrip is your transport: it sends one message and returns the reply.
func handshake(serverPublicKey, prologue []byte, roundTrip func([]byte) ([]byte, error)) (*noiseproto.Session, error) {
    session, err := noiseproto.NewSession(&noiseproto.SessionConfig{
        Pattern:       noise.HandshakeNK,
        PeerStaticKey: serverPublicKey,
        IsInitiator:   true,
        Prologue:      prologue, // must be the same on both sides
    })
    if err != nil {
        return nil, err
    }
    if err := run(session, roundTrip); err != nil {
        session.Destroy()
        return nil, err
    }
    return session, nil // the caller calls Destroy when it is finished
}

func run(session *noiseproto.Session, roundTrip func([]byte) ([]byte, error)) error {
    if err := session.InitHandshake(); err != nil {
        return err
    }
    msg1, _, err := session.HandshakeMessage(nil) // the initiator starts with nil
    if err != nil {
        return err
    }
    msg2, err := roundTrip(msg1)
    if err != nil {
        return err
    }
    _, done, err := session.HandshakeMessage(msg2)
    if err != nil {
        return err
    }
    if !done {
        return errors.New("handshake is not complete")
    }
    return nil
}
```

- When `done` is true, `Encrypt` and `Decrypt` work. Before that they return `ErrSessionNotReady`.
- NK has two handshake messages and XX has three. If `HandshakeMessage` returns a message, send it even when `done` is true.
- NK needs `PeerStaticKey` on the initiator. With XX it is optional: when it is set, a different peer key fails with `ErrStaticKeyMismatch`; when it is not set, check `PeerStaticPublicKey` yourself after the handshake.
- An NK responder sets `LocalStaticKey` to its persistent key. When the field is nil, `NewSession` generates a new key, which the initiator does not know.
- The session does not frame messages. Your transport must deliver each message whole.
- Call `SetPrologue`, if you use it, before `InitHandshake`.
- One message carries at most `MaxMessageSize` (65519) bytes of plaintext.
- Messages must be decrypted in the order in which they were encrypted.
- In a FIPS build `InitHandshake` returns `ErrFIPSUnsupported`. `NewSession` returns it too when it would have to generate a key.

### Channel Binding

A completed `noiseproto.Session` exposes its Noise handshake hash:

```go
binding, err := session.ChannelBinding()
if err != nil {
    return err // ErrSessionNotReady until the handshake completes
}
```

Why it identifies a session and not a pair of keys is in
[architecture.md](architecture.md#channel-binding).

Three properties of the accessor:

- It refuses with `ErrSessionNotReady` until the handshake completes. A hash
  taken mid-handshake commits to a peer that has not been authenticated yet.
- It returns a fresh copy each call, so a caller cannot mutate the session's
  own binding.
- The value is a digest over public handshake transcript data, not key
  material. It is safe to sign over or transmit, and holding onto it does not
  weaken forward secrecy.

## Wire Protocol

Every message is one length-prefixed frame over TCP: a 2-byte big-endian
length, then up to 65535 bytes of payload.

| Frame | Direction | Payload |
|---|---|---|
| 1 | client to server | `version (0x01)`, `suite`, then the suite's first handshake message |
| 2 | server to client | The suite's second handshake message, without a header |
| 3 | client to server | Encrypted JSON request |
| 4 | server to client | Encrypted JSON response; the server then closes the connection |

The server checks the version first (`ErrUnsupportedVersion`), then the suite
(`ErrUnsupportedSuite`). A first frame without the header is refused. For the
Noise suite the two header bytes are not part of the Noise message: they are
stripped and used as the Noise prologue. For the P-256 suite they belong to the
handshake message itself. `NoiseSuiteHeader` returns the bytes for a program
that drives the Noise handshake itself.

The suite selects the AEAD of frames 3 and 4, and with it the overhead:

| Suite | AEAD | Overhead per message | Largest JSON message |
|---|---|---|---|
| `0x01` | ChaCha20-Poly1305 | 16 bytes (tag) | 65519 bytes |
| `0x02` | AES-GCM | 28 bytes (nonce and tag) | 65507 bytes |

The response must fit in frame 4. It carries every certificate twice, in
`bundle_pem` and in `certificates`. When it does not fit, the server logs
`ErrFrameTooLarge` and closes the connection, and the client sees a failed read
instead of an error message.

### Request format

```json
{
    "method": "get_ca_bundle",
    "store_type": "root",
    "algorithm": "ECDSA"
}
```

| Field | Values |
|---|---|
| `method` | `get_ca_bundle`, the only method |
| `store_type` | Optional: `root`, `intermediate`, `leaf` or `end-entity`, in any case |
| `algorithm` | Optional: `RSA`, `ECDSA`, `Ed25519` or `DSA`, spelled exactly so |

An unknown filter value matches no certificate. The result is an empty bundle,
not an error.

### Response format

```json
{
    "bundle_pem": "-----BEGIN CERTIFICATE-----\n...",
    "certificates": ["base64-der-cert-1", "base64-der-cert-2"],
    "content_type": "application/pem-certificate-chain"
}
```

A failed request carries the reason in an `error` field instead.

## Errors

| Error | Where | Meaning |
|---|---|---|
| `bootstrap.ClientError` | client | Carries the `Stage`, the `Kind` sentinel and the cause |
| `bootstrap.ServerError` | client | The server answered with an `error` field |
| `bootstrap.ErrAlreadyConnected` | client | `Connect` on a connected client |
| `bootstrap.ErrConnectionFailed` | client | The dial or the exchange failed, or `GetCABundle` was called without a completed `Connect` |
| `bootstrap.ErrHandshakeIncomplete` | client | The server's message did not complete the Noise handshake |
| `truststrap.NoiseConfigError` | facade | Refused configuration; wraps `ErrInvalidConfig` |
| `truststrap.NoiseFetchError` | facade | Failed fetch; `Op` names the stage; wraps `ErrFetchFailed` |
| `noiseproto.ErrProtectedMemory` | keys | Locked memory could not be allocated or read |
| `noiseproto.ErrStaticKeyMismatch` | session | The peer's static key is not the configured `PeerStaticKey` |

`noiseproto.ErrFIPSUnsupported` and `bootstrap.ErrFIPSUnsupported` are separate
sentinels. Match the one of the package you call.

A connection refused by the rate limit or the connection limit is closed without
a reply, so the client reports a handshake failure.

## Testing

Let the operating system choose the port, and read it back with `Addr`:

```go
server, err := bootstrap.NewServer(&bootstrap.ServerConfig{
    ListenAddr: "127.0.0.1:0",
    StaticKey:  key,
    CABundler:  bundler,
})
if err != nil {
    t.Fatal(err)
}
if err := server.Start(); err != nil {
    t.Fatal(err)
}
t.Cleanup(func() {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    if err := server.Stop(ctx); err != nil {
        t.Errorf("bootstrap server did not drain: %v", err)
        return // Keep the key: a worker may still be using it.
    }
    key.Destroy()
})

addr := server.Addr().String() // Use this in the client configuration.
```

A server is single-use, and the error from `Stop` decides whether the key may be
destroyed; see the [lifecycle contract](#server-lifecycle-contract).

Tests that need X25519 fail in a FIPS build. Put them in files with the
`//go:build !fips` constraint.
