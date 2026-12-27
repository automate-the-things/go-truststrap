### Added

- **An SPKI pin states its hash** (#144): `SHA-384:<hex>` or `SHA-512:<hex>`. A pin
  that is only a hex digest is SHA-256, as before, so every pin in use stays valid.
  In Go, set `SPKIPin` in `SPKIConfig` or `spkipin.ClientConfig`; `SPKIPinSHA256`
  still takes a SHA-256 pin. `spkipin.ComputePin` computes a pin under a named hash,
  and `spkipin.ParsePin` reads one.
- **A caller limits the hashes it accepts** (#144): `AllowedHashes` in `SPKIConfig`,
  `TOFUConfig`, `spkipin.ClientConfig`, `spkipin.MutualConfig` and
  `bootstrapserver.Config`. A pin under another hash is refused before any
  comparison, with a `*spkipin.HashNotAllowedError` that names the hash.
- `TOFUConfig.PinHash` selects the hash of a pin captured on first use. Such a pin is
  stored in `Pin.SPKIPin` when its hash is not SHA-256. Stored SHA-256 pins do not
  change (#144).
- `--pin-hashes` on `truststrap fetch`, `spki fetch` and `serve`, and `--hash` on
  `spki show` (#144).
- **Kotlin SDK**: `PinHash` and `SpkiPin`, and `spkiPin` and `allowedHashes` in
  `SPKIConfig`, with the same rules (#144).

### Changed

- `spkipin.VerifySPKIPin` checks the format of the pin. A malformed pin is an
  `ErrInvalidPinFormat`, where it was a mismatch (#144).
- `truststrap fetch` stops when it refuses the value of `--spki-pin`. It tried the
  next method before (#144).
- The TOFU log entries name the pin `spki_pin`, not `spki_sha256` (#144).
