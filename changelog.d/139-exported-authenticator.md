### Added

- **Exported authenticators (RFC 9261) in Go** (#139): `pkg/exportedauth` lets a
  peer of a TLS 1.3 connection prove that it holds the key of a further
  certificate, bound to that connection, in both roles. The caller passes the
  signature schemes it allows, ML-DSA and classical, and a callback that
  validates the certificate. Shared test vectors are in
  `pkg/exportedauth/testdata`.
