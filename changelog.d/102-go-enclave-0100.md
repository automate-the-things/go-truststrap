### Changed — BREAKING

- **The static-key functions of `pkg/p256proto` take an `enclave.ByteAccess`**
  (#102), because go-enclave's constructors now return interfaces.
  `p256proto.NewStaticKey`, `p256proto.EncodeStaticKey` and
  `p256proto.DecodeStaticKey` took a `*enclave.MemoryEnclave` before. Build the
  value with `enclave.NewMemorySized` (was `NewMemoryEnclaveSized`). The scalar
  is still frozen read-only. Released in v0.7.0-alpha.
