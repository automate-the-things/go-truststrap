### Changed

- **`make test-fips` and the nightly FIPS job pin the Go Cryptographic Module**
  (#140). They build and test with `GOFIPS140=v1.26.0` and again with `latest`,
  both with `-tags fips` and `GODEBUG=fips140=only`.
  - `v1.26.0`: Built on the Go Cryptographic Module v1.26.0, NIST certificate
    5581, run in its approved mode.
  - `latest`: the toolchain's own crypto code, which has no certificate.
