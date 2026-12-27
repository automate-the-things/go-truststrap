### Added

- **`truststrap.NoiseConfig` can use the FIPS-approved P-256 suite** (#51).
  Released in v0.5.0-alpha.
  - `ServerP256StaticKey` is the server's uncompressed P-256 public key in hex.
  - `Suite` pins `truststrap.SuiteNoiseNK` or `truststrap.SuiteP256AESGCM`. The
    zero value selects Noise where X25519 is available and `ServerStaticKey` is
    set, and P-256 otherwise.
  - A malformed key, or a pinned suite without its key, is refused by
    `NewNoiseBootstrapper` with a `NoiseConfigError` that names the field and
    wraps `ErrInvalidConfig`.
  - If no configured suite is available, `FetchCABundle` fails before it connects,
    with a `NoiseFetchError` that wraps `ErrFetchFailed` and
    `bootstrap.ErrFIPSUnsupported`. A pinned suite is never replaced by another.

- **`NoiseBootstrapper.Close` ends a fetch in flight** (#51), while it dials, in
  the handshake or while it waits for the response. The fetch then fails with the
  new `truststrap.ErrClosed`, wrapped in `ErrFetchFailed`. Cancelling the context
  ends the fetch in the same way, with the context's error. When the interrupted
  step had failed, a `NoiseInterruptedError` also carries the transport's error.
  The bootstrapper can be used again after `Close`.

- **`bootstrap.Client.Close` ends a `Connect` or `GetCABundle` in flight** (#51)
  and is safe to call from any goroutine. The interrupted call returns the new
  `bootstrap.ErrClientClosed`. A closed client may `Connect` again.

- **Typed client errors in `pkg/noiseproto/bootstrap`** (#51). When `Connect` or
  `GetCABundle` fails at a stage of the exchange, the error is a `ClientError`
  with the stage, a sentinel and the cause. An error the server reports is a
  `ServerError` with its message. `ErrAlreadyConnected` and
  `ErrHandshakeIncomplete` are new sentinels. A suite refused before the dial,
  and `GetCABundle` without a connection, still return a sentinel error and no
  `ClientError`.

### Changed

- **Noise is refused only where X25519 does not work** (#51). Client and server
  now try an X25519 key generation. They refuse Noise in a `-tags fips` build and
  under `GODEBUG=fips140=only`, and allow it under `GODEBUG=fips140=on`, where it
  was refused before.

### Changed — BREAKING: the facade's FIPS refusal is `bootstrap.ErrFIPSUnsupported`

- `NoiseBootstrapper.FetchCABundle` reports a FIPS refusal as
  `bootstrap.ErrFIPSUnsupported` (#51). Code that tests
  `errors.Is(err, noiseproto.ErrFIPSUnsupported)` on its result must change.
  `ErrFetchFailed` still wraps the error. `docs/fips/engineering.md` lists which
  function returns which error.
