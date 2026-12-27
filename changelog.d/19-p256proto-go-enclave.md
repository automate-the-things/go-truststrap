### Changed

- **BREAKING: `pkg/p256proto` holds its keys in go-enclave instead of memguard**
  (#19). When locked memory runs out, the package now returns an error for that
  one handshake. memguard wiped every protected buffer in the process and
  panicked. Released in v0.5.0-alpha.

  **What changed in the API.**
  - `NewStaticKey`, `EncodeStaticKey` and `DecodeStaticKey` take a go-enclave
    buffer, today an `enclave.ByteAccess`, where they took a
    `*memguard.LockedBuffer`.
  - `SetMaxConcurrentResponders`, `MaxConcurrentResponders`,
    `DefaultMaxConcurrentResponders` and `ErrResourceExhausted` are removed. The
    process's locked-memory budget replaces the cap on concurrent responders.
  - `ErrProtectedMemory` is new. It wraps go-enclave's own error, so `errors.Is`
    also matches `enclave.ErrBudgetExhausted`,
    `enclave.ErrLockedMemoryUnavailable` or `enclave.ErrEnclaveDestroyed`.

  **What changed in behaviour.**
  - The scalar of a `StaticKey` is frozen read-only, so a write through a slice
    kept too long faults instead of changing the key.
  - A responder whose static key was destroyed after `NewResponder` fails the
    handshake with `ErrProtectedMemory`.
  - A responder's key schedule is one locked region instead of two, which halves
    the locked memory it needs before the peer is authenticated.

  **Who sets the budget.** `RLIMIT_MEMLOCK` applies to the whole process, so this
  package never calls `enclave.SetAllocator` or `enclave.WipeAll`. Your program
  may call both. Without a call to `SetAllocator`, the budget is the discovered
  `RLIMIT_MEMLOCK`. The `truststrap` command uses three quarters of the limit, or
  64 MiB when there is no limit, and wipes what is left when it exits.

- **Container builds can fetch modules that need git credentials** (#27). The
  `Dockerfile` and `test/integration/Dockerfile` read an optional BuildKit
  secret, `gomodauth`, for the `go mod download` step only. The credential does
  not reach a layer or the image metadata. Without the secret, the build uses the
  public module proxy.
