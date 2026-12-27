package com.automatethethings.truststrap.error

/** A failure of an RFC 9261 exported authenticator. Each cause has its own class. */
sealed class ExportedAuthException(message: String, cause: Throwable? = null) :
    TrustStrapException("Exported authenticator: $message", cause)

/** The list of allowed signature schemes is empty. */
class NoSchemesException : ExportedAuthException("no signature scheme allowed")

/** No security provider of the platform implements a scheme of the caller's list. */
class UnsupportedSchemeException(val scheme: String) :
    ExportedAuthException("unsupported signature scheme $scheme")

/** The connection is not a TLS 1.3 connection. */
class NotTls13Exception(val version: String) : ExportedAuthException("connection is $version, not TLS 1.3")

/** The TLS handshake has not finished, or it failed. */
class HandshakeIncompleteException : ExportedAuthException("TLS handshake is not complete")

/** The cipher suite is not one of the TLS 1.3 suites. */
class UnsupportedCipherSuiteException(val cipherSuite: String) :
    ExportedAuthException("unsupported cipher suite $cipherSuite")

/** The platform has no TLS exporter, or the exporter of the connection fails. */
class NoExporterException(val reason: String, cause: Throwable? = null) :
    ExportedAuthException("no TLS exporter: $reason", cause)

/** The server name is not a DNS host name, or a server set one. */
class InvalidServerNameException : ExportedAuthException("invalid server name")

/** The request context was already used on this connection. */
class ContextReusedException : ExportedAuthException("request context already used on this connection")

/** The connection has used the largest number of request contexts. */
class TooManyRequestsException : ExportedAuthException("too many requests on this connection")

/** A message of the peer does not have the encoding of RFC 9261 and RFC 8446. */
class MalformedMessageException(val part: String) : ExportedAuthException("malformed message: $part")

/** A message is larger than the SDK accepts or makes. */
class MessageTooLargeException : ExportedAuthException("message too large")

/** The request was made by an endpoint of the same role as the one that reads it. */
class WrongRoleException : ExportedAuthException("request comes from an endpoint of the same role")

/** A certificate cannot be parsed, or its key must not be used for signatures. */
class InvalidCertificateException(val reason: String, cause: Throwable? = null) :
    ExportedAuthException("invalid certificate: $reason", cause)

/** An answer was to be made without a certificate. */
class NoCertificatesException : ExportedAuthException("no certificates")

/** The private key is not the key of the end-entity certificate. */
class KeyMismatchException : ExportedAuthException("private key does not match the certificate")

/** No scheme is in the caller's list and in the request and fits the key. */
class NoCommonSchemeException : ExportedAuthException("no common signature scheme for this key")

/** The private key failed to sign. */
class SigningFailedException(cause: Throwable) : ExportedAuthException("signing failed", cause)

/** The authenticator answers another request. */
class ContextMismatchException : ExportedAuthException("authenticator answers another request")

/** The authenticator is signed with a scheme outside the caller's list. The signature was not checked. */
class SchemeNotAllowedException(val scheme: Int) :
    ExportedAuthException("signature scheme 0x${scheme.toString(16).padStart(4, '0')} not allowed")

/** The authenticator is of another connection or of the other role, or it was changed. */
class FinishedMismatchException : ExportedAuthException("Finished value does not match")

/** The signature does not verify with the key of the certificate. */
class InvalidSignatureException(cause: Throwable? = null) : ExportedAuthException("invalid signature", cause)

/** The request already had its answer. */
class AlreadyAnsweredException : ExportedAuthException("request already answered")

/** The peer answered with an authentic empty authenticator. */
class PeerDeclinedException : ExportedAuthException("peer declined to authenticate")

/** The caller's validator refused the certificate chain. */
class CertificateRejectedException(cause: Throwable) : ExportedAuthException("certificate rejected", cause)
