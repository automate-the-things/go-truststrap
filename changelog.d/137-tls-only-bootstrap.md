### Removed

- **BREAKING: the Noise and P-256 handshakes** (#137, #143). `pkg/noiseproto`,
  `pkg/noiseproto/bootstrap` and `pkg/p256proto` are gone, and with them
  `truststrap.NoiseConfig`, `NoiseBootstrapper`, `MethodNoise`, the suite
  selection, `AutoConfig.Noise`, `ErrFIPSUnsupported`, and the sentinels
  `ErrNotConnected`, `ErrAlreadyConnected` and `ErrClosed` of `pkg/truststrap`.
  Use the SPKI-pinned method. A client and a server from before this change do not
  interoperate with this version: update both, and give clients the server's SPKI
  pin in place of its Noise public key.
- **BREAKING: `truststrap noise`**, and `--noise-addr` and `--noise-server-key` of
  `truststrap fetch` (#137). Use `truststrap spki fetch`, and `--server-url` with
  `--spki-pin`.
- The dependency `github.com/flynn/noise`, and `org.json` for users of the Kotlin
  SDK (#137).

### Added

- **`pkg/bootstrapserver`**: a server for the CA bundle over TLS 1.3, and its HTTP
  handler for a program that has its own TLS server (#137). It serves clients that
  verify it by a pin, by a DANE record or by their trust store. It does not serve
  a bundle file in part: a PEM block that is cut off or damaged is an error.
- **Two-sided SPKI pinning** (#137): each side presents a certificate and checks
  the other side's key inside the handshake. In Go, set `SPKIConfig.Certificate`,
  or use `spkipin.NewMutualDialer` and `NewMutualServerTLSConfig`. On the command
  line, use `serve --client-pin`, and `--client-cert` with `--client-key` on `fetch`
  and `spki fetch`. An empty value, or only one of the two client flags, is an
  error, and so is a certificate or key file with a PEM block that is cut off, or
  with a second private key. A client refuses a server that
  does not ask for its certificate, with `spkipin.ErrClientCertificateNotRequested`
  in Go and a `ClientCertificateNotRequestedException` in Kotlin.
- **`spkipin.Exporter`**: the `tls-exporter` channel binding of a session
  (RFC 9266) (#137).
- `KeyExchangeGroups` for the pinned client and the server. The default is the
  standard library's, hybrid post-quantum groups first (#137).
- **Kotlin SDK**: two-sided pinning with `ClientIdentity`, `PinnedTls` for your own
  connections, and `TlsExporter` where the platform has an exporter (#137).

### Changed — BREAKING

- **`truststrap serve` speaks TLS 1.3 on port 8443**, not Noise on 8445 (#137). It
  takes `--cert-file` and a PEM PKCS#8 `--key-file`, whose default is now
  `truststrap-tls.key`; it makes both files if neither exists, and a start that fails leaves neither.
  Starts at the same time on the same files take turns and share one identity.
  An old Noise key file is not usable. The systemd environment file gains `TRUSTSTRAP_CERT_FILE`,
  and its `TRUSTSTRAP_KEY_FILE` and `TRUSTSTRAP_LISTEN` values change: update the
  unit and the file together.
- **TLS 1.3 only** (#137). Every method of the Go library, the CLI and the Kotlin
  SDK refuses a server that offers an older version.
- **HTTPS only** (#137). A fetch by any network method fails with
  `spkipin.ErrInsecureURL`, before anything is sent, a DNS query included, if
  the server URL is not `https`. `spkipin.NewHTTPSClient` gives your own fetches the same rule.
- **A fetch that ends closes the connection it was making** (#137), whether the
  server stalls in the handshake or a proxy does. The connect and the handshake
  have a limit in every network method.
- **No fetch follows a redirect** (#137). It fails with `spkipin.ErrRedirect` in Go
  and a `RedirectRefusedException` in Kotlin, and nothing is sent to the
  destination: configure the URL of the server that has the bundle.
- **A pin matches the server's own certificate only** (#137). A pin of another
  certificate in the server's chain no longer verifies: pin the end-entity
  certificate's key.
- **The default method order is DANE, SPKI, direct** (#137).
- **A bundle over 1 MiB is an error** (#137). It was cut at the limit without
  notice. In the Kotlin SDK, a response that ends before the length the server
  announced is an error on Java 17 too.
- **Kotlin SDK** (#137): the Noise method is gone, only `https` URLs are accepted,
  and the DANE method refuses with a `DANEException` until the SDK has a resolver.

### Changed

- **A FIPS build leaves nothing out** (#137). Every method, the server and the CLI
  run under `GODEBUG=fips140=only` with one code path.
