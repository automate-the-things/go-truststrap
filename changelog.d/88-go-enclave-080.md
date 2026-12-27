### Changed

- **The `truststrap` command waits at most two seconds to wipe locked memory when
  it exits** (#88), and logs memory corruption that go-enclave found. This came
  with go-enclave v0.8.0-alpha, where `enclave.WipeAll` takes a context, `Destroy`
  returns an error, and `EqualTo` returns `(bool, error)` and replaces
  `EqualToErr`. Code that calls go-enclave itself must follow these changes. The
  `Destroy` methods of the `StaticKey` types still return nothing. Released in
  v0.6.0-alpha.
