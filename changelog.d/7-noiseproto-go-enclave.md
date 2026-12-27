### Changed

- **BREAKING: `pkg/noiseproto` holds Noise static keys in go-enclave, and
  memguard is no longer a dependency** (#7). The private key is in locked memory,
  counted against the process's locked-memory budget and frozen read-only. When
  the budget is used up, the call returns `noiseproto.ErrProtectedMemory`, which
  wraps go-enclave's own error. memguard wiped every protected buffer in the
  process and panicked. Released in v0.5.0-alpha.

  **What changed in the API.**
  - `StaticKey` no longer embeds `noise.DHKey`, so it has no `Private` or `Public`
    field. Use `PublicBytes()` for a copy of the public key, and
    `WithDHKey(func(noise.DHKey) error) error` to use the key pair during one
    callback.
  - `SessionConfig.LocalStaticKey` and `bootstrap.ServerConfig.StaticKey` take a
    `*noiseproto.StaticKey` where they took a `*noise.DHKey`. `NewServer` refuses
    a destroyed key.
  - `Session.LocalStaticPrivateKey()` is removed.
  - `Session.Destroy()` is new. It releases a static key that the session
    generated, and never one that the caller supplied. Afterwards `InitHandshake`
    and `HandshakeMessage` return the new `ErrSessionDestroyed`, and `Encrypt`,
    `Decrypt` and `ChannelBinding` return `ErrSessionNotReady`.
  - `EncodeStaticKey` on a destroyed key returns `ErrProtectedMemory` instead of
    `ErrInvalidKeySize`.

  **What changed in behaviour.** `NewSession` generates a static key only for a
  role that needs one, so the client side of Noise_NK no longer creates one. If
  the server's key is destroyed while it runs, each Noise connection fails with an
  error that wraps `enclave.ErrEnclaveDestroyed`, and the server keeps running.

  **What remains.** Each X25519 operation still leaves one copy of the private key
  on the ordinary heap, made by `crypto/ecdh`. `docs/noise/engineering.md` lists
  every secret of the Noise path and where it is held.
