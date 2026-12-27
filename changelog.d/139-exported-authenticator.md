### Added

- **Exported authenticators (RFC 9261) in Go and Kotlin** (#139).
  `pkg/exportedauth` and the Kotlin SDK let a peer of a TLS 1.3 connection prove
  that it holds the key of a further certificate, bound to that connection. Both
  the client and the server can ask and answer. The caller passes the signature
  schemes it allows, ML-DSA and classical, and a callback that validates the
  certificate. In Kotlin, the TLS exporter comes from Android (API level 31) or
  from the caller; a platform without one, such as the JDK, is refused with a
  `NoExporterException`.
