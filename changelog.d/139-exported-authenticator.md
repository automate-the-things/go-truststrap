### Added

- **Exported authenticators (RFC 9261) in Go and Kotlin** (#139): `pkg/exportedauth` and the Kotlin SDK let a
  peer of a TLS 1.3 connection prove that it holds the key of a further
  certificate, bound to that connection, in both roles. The caller passes the
  signature schemes it allows, ML-DSA and classical, and a callback that
  validates the certificate. Shared test vectors are in
  `pkg/exportedauth/testdata`. In Kotlin, the exporter comes from Android (API
  level 31) or from the caller, and a platform without one is refused with a
  `NoExporterException`.
