# Bootstrap Server: Engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

How to embed the bootstrap server from `pkg/noiseproto/bootstrap` in a Go
program. The key and server lifecycle contract is in
[Noise engineering](../noise/engineering.md). The P-256 static key is in
[suite negotiation](../suite-negotiation/engineering.md).

## `BundleProvider`

The server gets its CA bundle from an interface with one method:

```go
type BundleProvider interface {
    CABundle() ([]byte, error)
}
```

Any type with that method satisfies it, so a service that already produces a CA
bundle can be passed directly. To serve a file:

```go
type FileBundler struct {
    path string
}

func (f *FileBundler) CABundle() ([]byte, error) {
    return os.ReadFile(f.path)
}
```

Pass it to the server:

```go
server, err := bootstrap.NewServer(&bootstrap.ServerConfig{
    ListenAddr: ":8445",
    StaticKey:  key, // *noiseproto.StaticKey
    CABundler:  &FileBundler{path: "/etc/ssl/ca-bundle.pem"},
})
```

Contract:

- The server calls `CABundle` once per bundle request and caches nothing.
- Each connection has its own goroutine, so `CABundle` must be safe for
  concurrent use.
- The result is PEM. Blocks that are not `CERTIFICATE` are skipped. A certificate
  that does not parse fails the request.
- The server applies the client's store type and algorithm filters after
  `CABundle` returns.
- The encrypted response must fit in one frame of `MaxFrameSize` (65535) bytes.
  It carries each certificate twice, in `bundle_pem` and in `certificates`. For
  a larger response the server logs the write failure and closes the connection
  without a reply.
- `NewServer` accepts a nil `CABundler`. Bundle requests then fail with
  `ErrBundlerNotConfigured`.

## Server limits

`NewServer` writes these defaults into the `ServerConfig` it is given:

| Field | Default | Notes |
|-------|---------|-------|
| `ListenAddr` | `:8445` | |
| `MaxConnections` | 100 | Above `MaxMaxConnections` (10000), `NewServer` returns `ErrMaxConnections`. |
| `ReadTimeout`, `WriteTimeout` | 10 s | Applied to each frame. |
| `RateLimit`, `RateBurst` | 10 per second, 20 | Per client IP address, counted per connection. |

A connection over the connection limit or the rate limit is closed without a
reply. `truststrap serve` sets only the listen address and the connection limit.

## Sizing locked memory

This section is for programs that build a binary, not for libraries.

`pkg/noiseproto` and `pkg/p256proto` both allocate protected memory from **one
process-wide budget**, `enclave.ProcessAllocator` in
`github.com/jeremyhahn/go-enclave`:

| Package | What it allocates from the budget |
|---------|-----------------------------------|
| `pkg/noiseproto` | The private scalar of each `StaticKey`, until `Destroy`. The server allocates nothing more per Noise connection. |
| `pkg/p256proto` | The private scalar of each `StaticKey`, until `Destroy`, and the key schedule and transport keys of each handshake while it runs. |

With the P-256 suite, the budget therefore has to cover concurrent handshakes.
When the budget refuses an allocation, that one operation fails: the error
matches the package's own `ErrProtectedMemory` and `enclave.ErrBudgetExhausted`.
On the server, a refused P-256 handshake ends that connection and the server
keeps running.

`RLIMIT_MEMLOCK` is process-scoped, so **the binary sizes the budget, not the
library**. The packages under `pkg/` never call `enclave.SetAllocator` or
`enclave.WipeAll`. A binary that wants its own budget installs an allocator
before it constructs a key, client or server:

```go
func main() {
    // Must not exceed the process's RLIMIT_MEMLOCK.
    budget, err := enclave.NewAllocatorWithinRLimit(4 << 20)
    if err != nil {
        log.Fatal(err)
    }
    if err := enclave.SetAllocator(budget); err != nil {
        log.Fatal(err)
    }
    defer func() {
        ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
        defer cancel()
        if held, err := enclave.WipeAll(ctx); err != nil || held > 0 {
            log.Printf("protected memory sweep: held=%d err=%v", held, err)
        }
    }()
    // ... construct the bootstrap client or server ...
}
```

Installation is one-shot. Once any allocator exists, including the default,
`SetAllocator` returns `enclave.ErrAllocatorInstalled`.

Installing nothing is supported. The first allocation then installs a default
whose budget is the discovered `RLIMIT_MEMLOCK`, with no headroom for memory
locked outside the allocator.

The `truststrap` binary installs three quarters of `RLIMIT_MEMLOCK`, or 64 MiB
when no limit applies. If it cannot install that budget, it logs a warning and
uses the default.
