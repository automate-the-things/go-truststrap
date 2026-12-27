# Exported authenticators: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [documentation index](../README.md), [specification](../SPEC.md). Code: `pkg/exportedauth` in Go and `sdk/kotlin`, package `com.automatethethings.truststrap.exportedauth`, in Kotlin.

With an exported authenticator ([RFC 9261](https://www.rfc-editor.org/rfc/rfc9261)), a peer of an established TLS 1.3 connection proves that it holds the private key of a further certificate. The proof is bound to that connection. Both the client and the server can ask for one.

The library makes and checks the messages. The application carries them, on the TLS connection itself or on a channel that is as secure.

**No RFC 9261 implementation of another project has been tested against.** Go and Kotlin make and accept the same messages, in both roles, on the shared vectors. The Go tests also compute the expected bytes a second time in the test code.

## Go API

The side that asks:

```go
state := tlsConn.ConnectionState() // after the handshake
conn, err := exportedauth.NewConnection(&state, exportedauth.Config{
    Role:    exportedauth.RoleClient,
    Schemes: []tls.SignatureScheme{tls.MLDSA65, tls.ECDSAWithP256AndSHA256},
})
if err != nil {
    return err
}
req, err := conn.NewRequest(exportedauth.RequestOptions{ServerName: "other.example"})
if err != nil {
    return err
}
// Send req.Bytes() to the peer and read its answer.
identity, err := req.Verify(answer, func(chain []*x509.Certificate) error {
    intermediates := x509.NewCertPool()
    for _, certificate := range chain[1:] {
        intermediates.AddCert(certificate)
    }
    _, err := chain[0].Verify(x509.VerifyOptions{
        Roots: roots, Intermediates: intermediates, DNSName: "other.example",
    })
    return err
})
```

The side that answers has its own `conn`, made with the other role:

```go
peerReq, err := conn.ParseRequest(message)
if err != nil {
    return err
}
answer, err := peerReq.Authenticate(chainDER, signer) // or peerReq.Decline()
```

- Make one `Connection` for a TLS connection and keep it as long as that connection. It remembers the request contexts. Two `Connection` values for one TLS connection do not know each other's contexts.
- Leave `Renegotiation` in the `tls.Config` at its default, `tls.RenegotiateNever`. With any other value `NewConnection` returns `ErrNoExporter`, on TLS 1.3 too.
- `VerifyOptions` accepts only certificates for server authentication by default. To check the certificate of a client, put `x509.ExtKeyUsageClientAuth` in its `KeyUsages`.
- `signer` is any `crypto.Signer`, so the key can be in a hardware module.
- `NewConnectionFromExporter` takes the exporter as a function, for a TLS library other than `crypto/tls`. The caller then vouches that the handshake is complete. It takes the five cipher suites of TLS 1.3, the two AES-CCM suites that `crypto/tls` does not have included.
- `AuthenticatorContext` reads the request context from an authenticator, for an application with several open requests. An empty authenticator carries no context, so the application must know which request it answers.

## Kotlin API

The side that asks:

```kotlin
val connection = ExportedAuthConnection.fromSocket(
    socket, // an SSLSocket after the handshake
    listOf(SignatureScheme.ML_DSA_65, SignatureScheme.ECDSA_SECP256R1_SHA256),
)
val request = connection.newRequest(serverName = "other.example")
// Send request.toByteArray() to the peer and read its answer.
val identity = request.verify(answer) { chain ->
    validate(chain, "other.example") // the application's own check; it throws to refuse
}
```

The side that answers has its own `connection`:

```kotlin
val peerRequest = connection.parseRequest(message)
val answer = peerRequest.authenticate(chain, privateKey) // or peerRequest.decline()
```

- `fromSocket` and `fromEngine` use the exporter of the platform, which Android has from API level 31 (`android.net.ssl.SSLSockets` and `SSLEngines`). They take the role from the connection. On a platform without it, the JDK included, they throw `NoExporterException`.
- `fromExporter` takes the exporter as a function, for another TLS library. The caller then gives the role, the version and the cipher suite, and vouches that the handshake is complete.
- `privateKey` is any key that a security provider can sign with, so it can be in the Android Keystore. The answer is checked with the key of the certificate before it is returned, and `KeyMismatchException` tells that they differ.
- The rules of the Go API hold: one `ExportedAuthConnection` for a TLS connection, the same checks in the same order, and one answer to a request. The rest of this page names the Go symbols.

The signatures come from the installed security providers, so a scheme can be missing on a platform, ML-DSA on an older one above all. `SignatureScheme.supported()` tells which are there, and a list with a missing one gives `UnsupportedSchemeException`. The SDK brings no provider.

## What is checked

`Request.Verify` checks in this order, and stops at the first failure:

1. There is a validation callback, and the request has no answer yet.
2. The encoding is the one RFC 9261 section 5.2 defines, with no certificate extension: the requests ask for none. The authenticator is at most `MaxAuthenticatorSize` (262144) bytes; a larger one gives `ErrMessageTooLarge`.
3. The context is the one of the request.
4. The signature scheme is in the caller's list.
5. The `Finished` value is right, in a constant-time comparison. It depends on the connection, the role of the sender, the request and the other two messages.
6. The certificates parse, and the key usage of the first one allows signatures: if the extension is there, it has the `digitalSignature` bit. An extension with no bit set allows nothing.
7. The signature verifies with the key of the first certificate. An ECDSA scheme fits the keys of its own curve only.
8. The caller's callback accepts the chain.

An empty authenticator has only a `Finished` value, so checks 3, 4, 6, 7 and 8 do not apply to it.

`ParseRequest` reads requests of at most `MaxRequestSize` (65536) bytes. It ignores extensions that it does not know.

The package holds no trust store. Without a callback, `Verify` returns `ErrNoValidator`. The server name of a request is a DNS host name, and `NewRequest` and `ParseRequest` refuse anything else. It is a hint for the peer: checking the name in the certificate is part of the callback.

## One answer to a request

A request context is 32 fresh random bytes. The first authentic answer closes the request, also when it is a refusal or when the callback rejects the certificate; every later or simultaneous one gets `ErrAlreadyAnswered`, also through a copy of the `Request`. Only a call without a callback gets `ErrNoValidator` instead. A message that fails checks 2 to 7 is not an answer, and the request stays open.

The answering side makes one answer for a context. A context is used once on a connection, in either direction; a second use gets `ErrContextReused`.

One `Connection` accepts `MaxContexts` (16384) contexts, of both directions together, and then returns `ErrTooManyRequests`. These count, for as long as the `Connection` exists:

- Each request that `NewRequest` makes, also when no answer comes.
- Each request of the peer that `Authenticate` or `Decline` answers. One that `ParseRequest` only reads does not count, and neither does one for which `Authenticate` fails.

The package answers requests only. It neither makes nor accepts the spontaneous server authenticators of RFC 9261 section 3.

## Signature schemes

The caller passes the schemes its policy allows, in order of preference. `SupportedSchemes` returns what the build can do:

| Scheme | Value | Standard library |
|---|---|---|
| `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | `0x0403`, `0x0503`, `0x0603` | `crypto/ecdsa` |
| `ed25519` | `0x0807` | `crypto/ed25519` |
| `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` | `0x0804`, `0x0805`, `0x0806` | `crypto/rsa`, keys up to 8192 bits |
| `mldsa44`, `mldsa65`, `mldsa87` | `0x0904`, `0x0905`, `0x0906` | `crypto/mldsa` |

Any other scheme in the list gives `ErrUnsupportedScheme` when the `Connection` is made. That includes RSASSA-PKCS1-v1_5, which RFC 9261 section 5.2.2 excludes.

All the schemes work under `GODEBUG=fips140=only` with `GOFIPS140=v1.26.0` and with `GOFIPS140=latest`, the two values that `make test-fips` uses. The Go Cryptographic Module v1.0.0 has no ML-DSA: in a build with `GOFIPS140=v1.0.0` the three ML-DSA schemes are unsupported.

A request sends the list in `signature_algorithms` and has no `signature_algorithms_cert` extension. The package does not check which algorithms sign the certificates of the chain: that is part of the callback.

## Errors

In Go, all errors are sentinel values for `errors.Is`, in `pkg/exportedauth/errors.go`. In Kotlin, each has a class under `ExportedAuthException`, in `error/ExportedAuthErrors.kt`: `ErrPeerDeclined` is `PeerDeclinedException`. `ErrInvalidRole`, `ErrNoSigner` and `ErrNoValidator` have none, because the Kotlin types do not allow those mistakes.

The tables list every case in which the Go package returns each error.

### Making the connection object

`NewConnection` and `NewConnectionFromExporter` return these:

| Error | Returned when |
|---|---|
| `ErrHandshakeIncomplete` | The `tls.ConnectionState` says that the handshake is not complete. `NewConnectionFromExporter` cannot see this. |
| `ErrInvalidRole` | `Config.Role` is neither `RoleClient` nor `RoleServer`. |
| `ErrNoSchemes` | `Config.Schemes` is empty. |
| `ErrUnsupportedScheme` | `Config.Schemes` has a scheme that is not in `SupportedSchemes`. |
| `ErrMessageTooLarge` | `Config.Schemes` has more than 256 entries. |
| `ErrNotTLS13` | The version of the connection is not TLS 1.3. |
| `ErrUnsupportedCipherSuite` | The cipher suite is not one of the five of TLS 1.3. |
| `ErrNoExporter` | One of these: <br>- The `tls.Config` of the local side allows renegotiation: its `Renegotiation` field is not `tls.RenegotiateNever`, the default. `crypto/tls` then refuses to export, on TLS 1.3 too, where renegotiation does not exist. <br>- The `tls.ConnectionState` is nil, or does not come from a `tls.Conn`. <br>- `ExporterParams.Export` is nil, returns an error, which is wrapped, or returns a value of the wrong length. |

### Asking and checking the answer

`NewRequest` and `Request.Verify` return these. `AuthenticatorContext` returns only `ErrMalformedMessage` and `ErrMessageTooLarge`, in the same cases as `Verify`.

| Error | Returned when |
|---|---|
| `ErrInvalidServerName` | `NewRequest` gets a server name that is not a DNS host name, or a server sets one. |
| `ErrTooManyRequests` | `NewRequest` is called on a connection that has used `MaxContexts` contexts. |
| `ErrNoValidator` | The validation callback is nil. This is checked first, so a request that had its answer gives this error too. The call does not close an open request. |
| `ErrAlreadyAnswered` | The request had its answer: an accepted one, a refusal by the peer, or one that the callback rejected or is still checking. `Verify` then does not read the new message, so a malformed one gives this error too. Of several authentic answers checked at the same time, all but one get it. |
| `ErrMessageTooLarge` | The authenticator is larger than `MaxAuthenticatorSize`. |
| `ErrMalformedMessage` | The authenticator does not have the encoding of RFC 9261. This includes an empty input, a message that is cut off or has bytes after its end, another kind of message, such as a request, a `Certificate` message without a certificate, and a certificate entry with an extension. |
| `ErrContextMismatch` | The authenticator has a certificate, and its context is not the one of the request: it answers another request, on this connection or another, or the context was changed on the way, in the request or in the answer. An empty authenticator has no context and gives `ErrFinishedMismatch` instead. |
| `ErrSchemeNotAllowed` | The scheme is outside the caller's list. Neither the `Finished` value nor the signature was checked. |
| `ErrFinishedMismatch` | One of these: <br>- The peer answered this request on another connection. A TLS proxy between the peers has this effect. <br>- The authenticator was made with the TLS role of the asking side, not of the peer. <br>- The authenticator was changed on the way. <br>- The request was changed on the way, so the peer answered other bytes than the ones that were sent. <br>- An empty authenticator answers another request. |
| `ErrInvalidCertificate` | A certificate of the chain, not only the first, does not parse, or the key usage of the first one does not allow signatures. |
| `ErrInvalidSignature` | The `Finished` value is right, so the message comes from the peer, but one of these holds: <br>- The signature does not verify with the key of the first certificate: the peer does not hold the private key, or signed something else. <br>- The scheme does not fit the key: another key type, another curve or another ML-DSA parameter set. <br>- The RSA key is larger than 8192 bits, too small for the hash of the scheme, or refused by `crypto/rsa`. By default that is a key under 1024 bits, and under `GODEBUG=fips140=only` one under 2048 bits. |
| `ErrPeerDeclined` | The peer sent an authentic empty authenticator. |
| `ErrCertificateRejected` | The callback returned an error, which is wrapped. The request is closed. |

### Answering

`ParseRequest`, `PeerRequest.Authenticate` and `PeerRequest.Decline` return these:

| Error | Returned when |
|---|---|
| `ErrWrongRole` | `ParseRequest` reads a request of an endpoint with the local role: the local side's own request came back, or both sides set the same role. |
| `ErrMessageTooLarge` | `ParseRequest` gets a request larger than `MaxRequestSize`, or `Authenticate` would make an authenticator larger than `MaxAuthenticatorSize` or with a signature over 65535 bytes. |
| `ErrMalformedMessage` | `ParseRequest` gets a message that does not have the encoding of RFC 9261. This includes an empty input, a message that is cut off or has bytes after its end, another kind of message, such as an authenticator, an extension that occurs twice, a missing or empty `signature_algorithms`, a `server_name` from a server, and a `server_name` that is not one DNS host name. |
| `ErrNoCertificates` | `Authenticate` gets an empty chain. |
| `ErrNoSigner` | `Authenticate` gets a nil signer. |
| `ErrInvalidCertificate` | A certificate given to `Authenticate` does not parse, or the key usage of the first one does not allow signatures. |
| `ErrKeyMismatch` | The public key of the signer is not the key of the first certificate, or the certificate has a key of a type that Go does not know. |
| `ErrNoCommonScheme` | No scheme is in the caller's list and in the request and also fits the key. |
| `ErrSigningFailed` | The signer returned an error, which is wrapped. |
| `ErrContextReused` | The context was used on this connection: `Authenticate` or `Decline` already answered it or is answering it now, or it is the context of a request that the local side made. `ParseRequest` does not check this. |
| `ErrTooManyRequests` | `Authenticate` or `Decline` is called on a connection that has used `MaxContexts` contexts. |

### Differences in Kotlin

- `NoExporterException` also tells that the platform has no exporter, or that the connection is not open. `fromSocket` and `fromEngine` look for the exporter of the platform before they check anything else.
- `UnsupportedSchemeException` depends on the installed security providers.
- `KeyMismatchException` tells that the new signature does not verify with the key of the certificate. A private key that cannot sign with the chosen scheme gives `SigningFailedException`.
- `InvalidCertificateException` also refuses PEM, and bytes after the certificate.
- `InvalidSignatureException` also tells that the security provider failed to check the signature. The provider sets the smallest RSA key.
- There is no limit of 256 schemes.

## Test vectors

`pkg/exportedauth/testdata/vectors.json` is for the Go package, for the Kotlin SDK and for implementations in other languages. Byte strings are hexadecimal, and cipher suites and signature schemes are decimal IANA values.

| Field | Content |
|---|---|
| `name` | The name of the vector. |
| `cipher_suite` | The cipher suite of the connection. It selects the hash function. |
| `authenticator_role` | The role that makes the authenticator. The other role makes the request. |
| `exporter_*` | The four exporter values of RFC 9261 section 5.1. They are random bytes, not the result of a handshake. |
| `request_*` | The context, schemes and server name of the request. The schemes are in the order of the message, and `server_name` follows `signature_algorithms`. |
| `certificate_chain`, `private_key_pkcs8` | The identity. The keys are for tests only. |
| `signature_scheme`, `signature` | The scheme, and the signature in the expected authenticator. |
| `expected_request`, `expected_authenticator`, `expected_empty_authenticator` | The messages. |
| `expected_signed_content` | The input of the signature. |

Most schemes are randomized, so a new signature gives other bytes. To compare bytes, use the recorded signature. To write new vectors, run `go test ./pkg/exportedauth -run TestVectors -update-vectors`.

## Tests

In `pkg/exportedauth`:

- `exportedauth_test.go` covers a proof with every scheme that the build supports, in both roles, and each error of the package. Most of its tests use `crypto/tls` connections.
- `errors_test.go` covers the order of the checks, the limits that this page states as numbers, and the errors that need a special state, such as a connection at `MaxContexts`.
- `example_test.go` has the examples of the Go documentation, which `go test` runs: a server proves a second name, a client proves its certificate after the handshake, and a server declines.
- `vectors_test.go` checks that the package makes and accepts the messages of the vectors, and computes these messages a second time without the package's code, with the recorded signatures.
- `fuzz_test.go` covers the two parsers of messages from the peer.

In `sdk/kotlin`, `ExportedAuthTest.kt` covers the refusals, `ExportedAuthConnectionTest.kt` the exporter of the platform, and `VectorsTest.kt` reads the shared vectors. `make test-sdk-kotlin` runs them. The JDK has no Android exporter, so a stand-in with the same methods takes its place: **the SDK has not been run on an Android device.**
