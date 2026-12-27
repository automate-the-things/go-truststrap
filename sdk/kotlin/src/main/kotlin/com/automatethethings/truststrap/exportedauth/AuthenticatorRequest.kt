package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.AlreadyAnsweredException
import com.automatethethings.truststrap.error.CertificateRejectedException
import com.automatethethings.truststrap.error.ContextMismatchException
import com.automatethethings.truststrap.error.FinishedMismatchException
import com.automatethethings.truststrap.error.InvalidCertificateException
import com.automatethethings.truststrap.error.InvalidSignatureException
import com.automatethethings.truststrap.error.KeyMismatchException
import com.automatethethings.truststrap.error.MessageTooLargeException
import com.automatethethings.truststrap.error.NoCertificatesException
import com.automatethethings.truststrap.error.NoCommonSchemeException
import com.automatethethings.truststrap.error.PeerDeclinedException
import com.automatethethings.truststrap.error.SchemeNotAllowedException
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean

/** The Key Usage extension of RFC 5280 section 4.2.1.3. Its first bit is digitalSignature. */
private const val OID_KEY_USAGE = "2.5.29.15"

/**
 * Validates the certificate chain of an authenticator, the end-entity certificate first, in the order
 * the peer sent it. It is called when the binding, the signature and the Finished value are right. An
 * exception refuses the authenticator. The SDK holds no trust store for it.
 */
fun interface CertificateValidator {
    fun validate(chain: List<X509Certificate>)
}

/**
 * What a valid authenticator proves: the peer holds the private key of the first certificate of
 * [chain]. [scheme] is the signature scheme of the proof.
 */
class AuthenticatedIdentity internal constructor(val chain: List<X509Certificate>, val scheme: SignatureScheme)

/** A request that the local endpoint made. It takes one answer. It is safe for concurrent use. */
class AuthenticatorRequest internal constructor(
    private val connection: ExportedAuthConnection,
    context: ByteArray,
    message: ByteArray,
) {
    private val requestContext = context.copyOf()
    private val message = message.copyOf()
    private val answered = AtomicBoolean()

    /** The request context. The answer carries the same value, unless the peer declines. */
    val context: ByteArray get() = requestContext.copyOf()

    /** Returns the encoded request, to be sent to the peer. */
    fun toByteArray(): ByteArray = message.copyOf()

    /**
     * Checks that [authenticator] is the peer's answer to this request, made on the same connection,
     * and returns the identity it proves (RFC 9261 section 7.4). Every refusal is an
     * [com.automatethethings.truststrap.error.ExportedAuthException].
     *
     * The first authentic answer is the only one: when the function returns an identity or throws
     * [PeerDeclinedException] or [CertificateRejectedException], every other call throws
     * [AlreadyAnsweredException]. An authenticator refused for another reason is not an answer, and
     * the request stays open.
     */
    fun verify(authenticator: ByteArray, validator: CertificateValidator): AuthenticatedIdentity {
        if (answered.get()) throw AlreadyAnsweredException()
        val answer = AuthenticatorMessage.decode(authenticator)
        val sender = connection.role.peer
        val proof = answer.proof
        if (proof == null) {
            checkFinished(answer, connection.emptyFinished(sender, message, requestContext))
            close()
            throw PeerDeclinedException()
        }
        if (!proof.context.contentEquals(requestContext)) throw ContextMismatchException()
        // RFC 9261 section 5.2.2: the scheme is one of those in the request.
        val scheme = connection.schemes.find { it.value == proof.scheme } ?: throw SchemeNotAllowedException(proof.scheme)

        // RFC 9261 section 5.2.3: Finished = HMAC(Finished MAC Key, Hash(Handshake Context ||
        // authenticator request || Certificate || CertificateVerify)).
        val transcript = connection.transcript(sender, message, proof.certificate, proof.certificateVerify)
        checkFinished(answer, connection.finished(sender, transcript))

        val chain = parseChain(proof.chain)
        // RFC 9261 section 5.2.2: the signature covers Hash(Handshake Context || authenticator
        // request || Certificate).
        val content = signedContent(connection.transcript(sender, message, proof.certificate))
        scheme.verify(chain[0].publicKey, content, proof.signature)

        close()
        try {
            validator.validate(chain.toList())
        } catch (e: Exception) {
            throw CertificateRejectedException(e)
        }
        return AuthenticatedIdentity(chain, scheme)
    }

    private fun checkFinished(answer: AuthenticatorMessage, want: ByteArray) {
        if (!MessageDigest.isEqual(answer.finished, want)) throw FinishedMismatchException()
    }

    private fun close() {
        if (!answered.compareAndSet(false, true)) throw AlreadyAnsweredException()
    }
}

/** A request that the peer made. It takes one answer. It is safe for concurrent use. */
class PeerAuthenticatorRequest internal constructor(
    private val connection: ExportedAuthConnection,
    private val message: ByteArray,
    private val content: RequestMessage,
) {
    /** The request context. */
    val context: ByteArray get() = content.context.copyOf()

    /**
     * The numbers of the signature schemes the peer accepts, in its order of preference. They can
     * include schemes that [SignatureScheme] does not have.
     */
    val schemes: List<Int> get() = content.schemes.toList()

    /** The host name the client asks a certificate for, or null. */
    val serverName: String? get() = content.serverName

    /**
     * Answers with an authenticator (RFC 9261 section 5.2). [chain] has the end-entity certificate
     * first, and [key] is its private key; a key of the Android Keystore works too. The signature
     * scheme is the first of the connection's that the request also has and that fits the key.
     *
     * A context is answered once on a connection, by [authenticate] or [decline]. A second answer
     * throws [com.automatethethings.truststrap.error.ContextReusedException]. When [authenticate]
     * fails, the request stays open.
     */
    fun authenticate(chain: List<X509Certificate>, key: PrivateKey): ByteArray =
        authenticate(chain.map { it.encoded }) { scheme, content -> scheme.sign(key, content) }

    internal fun authenticate(chain: List<ByteArray>, sign: (SignatureScheme, ByteArray) -> ByteArray): ByteArray {
        if (chain.isEmpty()) throw NoCertificatesException()
        val public = parseChain(chain)[0].publicKey
        val scheme = connection.schemes.find { it.value in content.schemes && it.fits(public) }
            ?: throw NoCommonSchemeException()
        val role = connection.role
        return answer {
            val certificate = encodeCertificate(content.context, chain)
            val signed = signedContent(connection.transcript(role, message, certificate))
            val signature = sign(scheme, signed)
            // A private key does not tell its public key, so check what it signed.
            try {
                scheme.verify(public, signed, signature)
            } catch (_: InvalidSignatureException) {
                throw KeyMismatchException()
            }
            val certificateVerify = encodeCertificateVerify(scheme.value, signature)
            val finished = connection.finished(role, connection.transcript(role, message, certificate, certificateVerify))
            // RFC 9261 section 5.2.4.
            val out = certificate + certificateVerify + handshake(TYPE_FINISHED, finished)
            if (out.size > MAX_AUTHENTICATOR_SIZE) throw MessageTooLargeException()
            out
        }
    }

    /** Answers with an empty authenticator: an authenticated refusal (RFC 9261 section 6). */
    fun decline(): ByteArray = answer {
        handshake(TYPE_FINISHED, connection.emptyFinished(connection.role, message, content.context))
    }

    /** Runs [build] with the context marked as used, and frees the context if it fails. */
    private fun answer(build: () -> ByteArray): ByteArray {
        connection.useContext(content.context)
        try {
            return build()
        } catch (e: Throwable) {
            connection.releaseContext(content.context)
            throw e
        }
    }
}

/**
 * Returns the request context that an authenticator carries, so that an application with several open
 * requests can find the right one (RFC 9261 section 7.2). Nothing is checked. An empty authenticator
 * carries none, and the result is then null.
 */
fun authenticatorContext(authenticator: ByteArray): ByteArray? =
    AuthenticatorMessage.decode(authenticator).proof?.context

/**
 * Returns the input of the signature of RFC 9261 section 5.2.2: 64 octets 0x20, the context string,
 * one zero octet and the hashed transcript.
 */
internal fun signedContent(transcript: ByteArray): ByteArray =
    (" ".repeat(64) + "Exported Authenticator\u0000").toByteArray(Charsets.US_ASCII) + transcript

/** Parses the certificates and checks that the key of the first one may sign. */
internal fun parseChain(encoded: List<ByteArray>): List<X509Certificate> {
    val factory = CertificateFactory.getInstance("X.509")
    val chain = encoded.map { der ->
        val certificate = try {
            factory.generateCertificate(der.inputStream()) as? X509Certificate
        } catch (e: CertificateException) {
            throw InvalidCertificateException("it does not parse", e)
        }
        // The factory also reads PEM, and ignores bytes after the certificate.
        if (certificate == null || !certificate.encoded.contentEquals(der)) {
            throw InvalidCertificateException("it is not one DER certificate")
        }
        certificate
    }
    // RFC 8446 section 4.4.2.2: the digitalSignature bit is set if the certificate has a Key Usage
    // extension. Look for the extension itself: a parser can give null for one it cannot read.
    val leaf = chain[0]
    if (leaf.getExtensionValue(OID_KEY_USAGE) != null && leaf.keyUsage?.firstOrNull() != true) {
        throw InvalidCertificateException("key usage does not allow signatures")
    }
    return chain
}
