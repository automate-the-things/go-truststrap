# Exported authenticators: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [engineering.md](engineering.md) for the API, the checks, the errors and the test vectors. Standard: [RFC 9261](https://www.rfc-editor.org/rfc/rfc9261).

## What it is for

A TLS handshake authenticates each side with at most one certificate, and often the client with none. Sometimes a peer must prove a further identity later, on the same connection:

- A server that was reached under one name proves that it also holds the certificate of another name.
- A client that connected without a certificate, or with a pinned key only, proves that it holds the key of a certificate.

An exported authenticator is that proof. The handshake is not repeated, and the TLS connection does not change. The proof is of no use on another connection.

## Where it sits

| Part | Task |
|---|---|
| TLS library | Runs the handshake and gives the exporter, a function that derives values from the secrets of the connection. |
| `pkg/exportedauth` in Go, `com.automatethethings.truststrap.exportedauth` in the [Kotlin SDK](../../sdk/kotlin/) | Makes and checks the messages. It opens no connection, and sends and receives nothing. |
| Application | Carries the messages, decides which certificates it trusts, and decides what a proven identity may do. |

The Go package and the Kotlin client each implement both sides, so either can ask and either can answer. The bootstrap methods and the `truststrap` command do not use this feature. An application calls it directly.

## Message flow

The side that asks can be the client or the server of the TLS connection.

1. Both sides complete a TLS 1.3 handshake. Each derives four values from the exporter: a handshake context and a `Finished` key for the client, and the same for the server (RFC 9261 section 5.1).
2. The asking side makes a request (section 4). It is a `ClientCertificateRequest` message from a client and a `CertificateRequest` message from a server. It holds a fresh random context and the signature schemes that the asking side accepts. A client can add the server name it wants a certificate for.
3. The application sends the request to the peer.
4. The peer answers in one of two ways:
   - With an authenticator (section 5.2): the TLS messages `Certificate`, `CertificateVerify` and `Finished`, one after the other. `CertificateVerify` holds the signature.
   - With an empty authenticator (section 6): `Finished` alone. This is a refusal. It comes from the peer of the connection, but it does not say why.
5. The application sends the answer back.
6. The asking side checks the answer, and then gives the certificate chain to the application's callback. If the callback accepts it, the result is the chain and the signature scheme.

## What the proof is bound to

| Bound to | How |
|---|---|
| The TLS connection | The signature and the `Finished` value cover the handshake context, which only the two ends of the connection can derive. If a proxy ends TLS between the peers, there are two connections, and the check fails. |
| The role of the sender | The client and the server have different exporter labels. A message cannot be sent back to its maker as an answer. |
| The request | Both values cover the whole request: its context, its signature schemes and its server name. |
| The certificate chain | Both values cover the `Certificate` message. |

The context is random so that somebody who has the peer's private key for a short time cannot make answers in advance.

## What the caller must do

- **Finish the handshake first.** A server must have verified the client's `Finished` message (section 9). The library checks this for `crypto/tls` connections. When you pass in an exporter function, you vouch for it.
- **Do not allow renegotiation in Go.** `crypto/tls` gives no exporter when the `tls.Config` allows renegotiation, on TLS 1.3 too, and the library then refuses the connection with [`ErrNoExporter`](engineering.md#making-the-connection-object). The default does not allow it.
- **Keep one connection object for each TLS connection.** It remembers which contexts were used. A second object for the same connection does not know them.
- **Carry the messages on a secure channel.** The TLS connection itself is the usual choice. Your protocol must also mark where a message ends, and whether it is a request or an answer.
- **Choose the signature schemes.** There is no default list.
- **Validate the certificate.** The library has no trust store. Your callback checks the chain, the validity period, the name, the purpose and, if you need it, revocation. It also decides which algorithms may sign the certificates of the chain.
- **Limit the waiting time.** A request has no expiry. If the peer never answers, the request stays open.
- **Act on the identity.** TLS does not record that an authenticator was accepted. Your application must store the result for this connection, and drop it when the connection closes.

## Limits

- TLS 1.3 only. RFC 9261 also permits TLS 1.2 and DTLS; the library refuses both.
- Every authenticator needs a request. The spontaneous server authenticators of section 3 are neither made nor accepted.
- Requests carry no extensions other than `signature_algorithms` and `server_name`. Certificate entries carry none, so there is no stapled OCSP response and no certificate timestamp.
- Only X.509 certificates are supported, as in RFC 9261 section 5.2.1. There are no raw public keys.
- An authenticator does not say when it was made. The asking side knows only that it was made after the request.
- Several authenticators on one connection prove several identities, one at a time. They do not prove that the identities belong together (section 9).
- In Kotlin, the connection's exporter comes from Android API level 31 or later. On another platform, the application must supply one.
- The number of requests on a connection and the size of the messages are limited. See [One answer to a request](engineering.md#one-answer-to-a-request) and [What is checked](engineering.md#what-is-checked).
