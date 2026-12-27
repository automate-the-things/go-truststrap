# Exported authenticators: engineering

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [documentation index](../README.md), [specification](../SPEC.md). Code: `pkg/exportedauth`.

With an exported authenticator ([RFC 9261](https://www.rfc-editor.org/rfc/rfc9261)), a peer of an established TLS 1.3 connection proves that it holds the private key of a further certificate. The proof is bound to that connection. Both the client and the server can ask for one.

The package makes and checks the messages. The application carries them, on the TLS connection itself or on a channel that is as secure.

**No other RFC 9261 implementation has been tested against.** The tests compare the package with itself, and with a second computation of the expected bytes in the test code.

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
- `signer` is any `crypto.Signer`, so the key can be in a hardware module.
- `NewConnectionFromExporter` takes the exporter as a function, for a TLS library other than `crypto/tls`. The caller then vouches that the handshake is complete.
- `AuthenticatorContext` reads the request context from an authenticator, for an application with several open requests. An empty authenticator carries no context, so the application must know which request it answers.

## What is checked

`Request.Verify` checks in this order, and stops at the first failure:

1. There is a validation callback, and the request has no answer yet.
2. The encoding is the one RFC 9261 section 5.2 defines, with no certificate extension: the requests ask for none.
3. The context is the one of the request.
4. The signature scheme is in the caller's list.
5. The `Finished` value is right, in a constant-time comparison. It depends on the connection, the role of the sender, the request and the other two messages.
6. The certificates parse, and the key usage of the first one allows signatures.
7. The signature verifies with the key of the first certificate. An ECDSA scheme fits the keys of its own curve only.
8. The caller's callback accepts the chain.

The package holds no trust store. Without a callback, `Verify` returns `ErrNoValidator`. The server name of a request is a hint for the peer: checking the name in the certificate is part of the callback.

## One answer to a request

A request context is 32 fresh random bytes. The first authentic answer closes the request, also when it is a refusal or when the callback rejects the certificate; every later or simultaneous one gets `ErrAlreadyAnswered`. A message that fails checks 2 to 7 is not an answer, and the request stays open.

The answering side makes one answer for a context. A context is used once on a connection, in either direction. One `Connection` accepts `MaxContexts` (16384) contexts and then returns `ErrTooManyRequests`.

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

All the schemes work under `GODEBUG=fips140=only` with `GOFIPS140=latest`, which is what `make test-fips` uses. The Go Cryptographic Module v1.0.0 has no ML-DSA: in a build with `GOFIPS140=v1.0.0` the three ML-DSA schemes are unsupported.

A request sends the list in `signature_algorithms` and has no `signature_algorithms_cert` extension. The package does not check which algorithms sign the certificates of the chain: that is part of the callback.

## Errors

All errors are sentinel values for `errors.Is`, in `pkg/exportedauth/errors.go`. The ones an application most often tells apart:

| Error | Returned when |
|---|---|
| `ErrNotTLS13`, `ErrHandshakeIncomplete`, `ErrNoExporter` | The connection cannot be used. |
| `ErrPeerDeclined` | The peer sent an authentic empty authenticator. |
| `ErrSchemeNotAllowed` | The scheme is outside the caller's list. The signature was not checked. |
| `ErrFinishedMismatch` | The authenticator is from another connection or the other role, or it was changed. A TLS proxy between the peers has this effect too. |
| `ErrInvalidSignature` | The peer does not hold the private key of the certificate. |
| `ErrCertificateRejected` | The callback returned an error, which is wrapped. |

## Test vectors

`pkg/exportedauth/testdata/vectors.json` is for this package and for implementations in other languages. Byte strings are hexadecimal, and cipher suites and signature schemes are decimal IANA values.

| Field | Content |
|---|---|
| `authenticator_role` | The role that makes the authenticator. The other role makes the request. |
| `exporter_*` | The four exporter values of RFC 9261 section 5.1. They are random bytes, not the result of a handshake. |
| `request_*` | The context, schemes and server name of the request. The schemes are in the order of the message, and `server_name` follows `signature_algorithms`. |
| `certificate_chain`, `private_key_pkcs8` | The identity. The keys are for tests only. |
| `signature_scheme`, `signature` | The scheme, and the signature in the expected authenticator. |
| `expected_request`, `expected_authenticator`, `expected_empty_authenticator` | The messages. |
| `expected_signed_content` | The input of the signature. |

Most schemes are randomized, so a new signature gives other bytes. To compare bytes, use the recorded signature. To write new vectors, run `go test ./pkg/exportedauth -run TestVectors -update-vectors`.

## Tests

`exportedauth_test.go` covers each refusal on `crypto/tls` connections. `vectors_test.go` reads the vectors and computes them a second time without the package's code. `fuzz_test.go` covers the two parsers of messages from the peer.
