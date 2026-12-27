package com.automatethethings.truststrap.error

/** A failure of an RFC 9261 exported authenticator. Each cause has its own class. */
sealed class ExportedAuthException(message: String, cause: Throwable? = null) :
    TrustStrapException("Exported authenticator: $message", cause)

/** The list of allowed signature schemes given to `fromSocket`, `fromEngine` or `fromExporter` is empty. */
class NoSchemesException : ExportedAuthException("no signature scheme allowed")

/**
 * A scheme of the caller's list is not available: no installed security provider implements it.
 * `SignatureScheme.supported()` returns the schemes that are.
 *
 * @property scheme the name of the first such scheme of the list.
 */
class UnsupportedSchemeException(val scheme: String) :
    ExportedAuthException("unsupported signature scheme $scheme")

/**
 * The connection is not a TLS 1.3 connection.
 *
 * @property version the negotiated version: the protocol name of the session, or the word "version" and
 * the number that was given to `fromExporter`, in hexadecimal.
 */
class NotTls13Exception(val version: String) : ExportedAuthException("connection is $version, not TLS 1.3")

/**
 * The TLS handshake has not finished, or it failed. `fromSocket` and `fromEngine` throw it.
 * `fromExporter` cannot see the state of the handshake: there, the caller makes sure that it is
 * complete.
 */
class HandshakeIncompleteException : ExportedAuthException("TLS handshake is not complete")

/**
 * The cipher suite is not one of the TLS 1.3 suites of RFC 8446 appendix B.4.
 *
 * @property cipherSuite the name of the suite in the session, or the number that was given to
 * `fromExporter`, in hexadecimal.
 */
class UnsupportedCipherSuiteException(val cipherSuite: String) :
    ExportedAuthException("unsupported cipher suite $cipherSuite")

/**
 * The platform has no TLS exporter, or the exporter of the connection failed: it threw an exception,
 * the connection is not open, or the value has the wrong length. On a platform without an exporter, the
 * JDK included, use `fromExporter` with the exporter of the TLS library.
 *
 * @property reason what is missing or failed, in English.
 */
class NoExporterException(val reason: String, cause: Throwable? = null) :
    ExportedAuthException("no TLS exporter: $reason", cause)

/**
 * The server name given to `newRequest` is not a DNS host name, or a server set one. In a request of the
 * peer, the same faults give [MalformedMessageException].
 */
class InvalidServerNameException : ExportedAuthException("invalid server name")

/**
 * The request context was already used on this connection. `authenticate` and `decline` throw it when
 * the request has its answer, when another call is making one, or when the context is that of a request
 * the local endpoint made or of another request it answered.
 */
class ContextReusedException : ExportedAuthException("request context already used on this connection")

/**
 * The connection has used the largest number of request contexts, `ExportedAuthConnection.MAX_CONTEXTS`
 * for both directions together. `newRequest`, `authenticate` and `decline` throw it. The answers to the
 * requests already made can still be checked.
 */
class TooManyRequestsException : ExportedAuthException("too many requests on this connection")

/**
 * A message of the peer does not have the encoding of RFC 9261 and RFC 8446, or holds something that is
 * not allowed there: a Certificate message with no certificate, a certificate with an extension, which
 * the requests of this SDK do not ask for, or a request with two extensions of one type, with no signature
 * scheme, with a server name that is not one DNS host name, or with a server name from a server.
 *
 * @property part the message, the list of extensions or the extension with the fault.
 */
class MalformedMessageException(val part: String) : ExportedAuthException("malformed message: $part")

/**
 * A message is larger than the SDK accepts or makes. It reads requests of at most 65536 bytes, and reads
 * and makes authenticators of at most 262144 bytes.
 */
class MessageTooLargeException : ExportedAuthException("message too large")

/**
 * The request was made by an endpoint of the same role as the one that reads it. `parseRequest` throws it
 * for the message type alone, also when the rest of the request is malformed.
 */
class WrongRoleException : ExportedAuthException("request comes from an endpoint of the same role")

/**
 * A certificate of the chain is not exactly one DER certificate, or the key of the first one must not be
 * used for signatures: it has a Key Usage extension without the digitalSignature bit. Both
 * `authenticate` and `verify` throw it.
 *
 * @property reason what is wrong with the certificate, in English.
 */
class InvalidCertificateException(val reason: String, cause: Throwable? = null) :
    ExportedAuthException("invalid certificate: $reason", cause)

/**
 * `authenticate` was called with an empty chain. An authenticator of the peer with no certificate in its
 * Certificate message gives [MalformedMessageException].
 */
class NoCertificatesException : ExportedAuthException("no certificates")

/**
 * The private key is not the key of the end-entity certificate: the signature it made does not verify
 * with that certificate. A key that cannot sign with the scheme at all, such as one of another algorithm,
 * gives [SigningFailedException].
 */
class KeyMismatchException : ExportedAuthException("private key does not match the certificate")

/** No scheme is in the caller's list and in the request and fits the key of the end-entity certificate. */
class NoCommonSchemeException : ExportedAuthException("no common signature scheme for this key")

/**
 * The private key failed to sign, or cannot sign with the scheme that fits the certificate. The cause is
 * the exception of the security provider.
 */
class SigningFailedException(cause: Throwable) : ExportedAuthException("signing failed", cause)

/**
 * The authenticator carries the context of another request. `authenticatorContext` reads the context, to
 * find the right one. An empty authenticator carries none: one for another request gives
 * [FinishedMismatchException].
 */
class ContextMismatchException : ExportedAuthException("authenticator answers another request")

/**
 * The authenticator names a signature scheme outside the caller's list. Neither its signature nor its
 * Finished value was checked, so it may not come from the peer.
 *
 * @property scheme the number that the authenticator has for the scheme.
 */
class SchemeNotAllowedException(val scheme: Int) :
    ExportedAuthException("signature scheme 0x${scheme.toString(16).padStart(4, '0')} not allowed")

/**
 * The Finished value of the authenticator is not the one for this request on this connection. The
 * authenticator is of another connection or of the other role, it is an empty one for another request, or
 * the request or the authenticator was changed on the way. A TLS proxy between the peers has this effect
 * too: each side then has a connection of its own. The context and the scheme are checked before: an
 * authenticator with another context gives [ContextMismatchException], and one with a scheme outside the
 * caller's list gives [SchemeNotAllowedException].
 */
class FinishedMismatchException : ExportedAuthException("Finished value does not match")

/**
 * The peer did not prove that it holds the private key of the end-entity certificate: the signature does
 * not verify with the key of the certificate, or the scheme does not fit that key. An ECDSA scheme fits
 * the keys of its own curve only, and an RSA key has at most 8192 bits and is long enough for the hash of
 * the scheme. The cause is the exception of the
 * security provider, if there was one.
 */
class InvalidSignatureException(cause: Throwable? = null) : ExportedAuthException("invalid signature", cause)

/**
 * The request already had its answer, or a concurrent call of `verify` closed it first. The first
 * authentic answer closes it, also when it is a refusal of the peer or when the caller's validator refuses
 * the chain. To ask again, make a new request.
 */
class AlreadyAnsweredException : ExportedAuthException("request already answered")

/**
 * The peer answered with an authentic empty authenticator: it declines to authenticate. The request is
 * closed.
 */
class PeerDeclinedException : ExportedAuthException("peer declined to authenticate")

/**
 * The caller's validator refused the certificate chain. The cause is the [Exception] it threw. The request
 * is closed.
 */
class CertificateRejectedException(cause: Throwable) : ExportedAuthException("certificate rejected", cause)
