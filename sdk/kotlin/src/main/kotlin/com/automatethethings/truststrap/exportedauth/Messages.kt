package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.MalformedMessageException
import com.automatethethings.truststrap.error.MessageTooLargeException
import com.automatethethings.truststrap.error.WrongRoleException

// Handshake message types: RFC 8446 section 4, and RFC 9261 section 8.3 for
// client_certificate_request.
internal const val TYPE_CERTIFICATE = 11
internal const val TYPE_CERTIFICATE_REQUEST = 13
internal const val TYPE_CERTIFICATE_VERIFY = 15
internal const val TYPE_CLIENT_CERTIFICATE_REQUEST = 17
internal const val TYPE_FINISHED = 20

// Extension types: RFC 6066 section 3 and RFC 8446 section 4.2.
private const val EXTENSION_SERVER_NAME = 0
private const val EXTENSION_SIGNATURE_ALGORITHMS = 13

/** The host_name type of RFC 6066 section 3. */
private const val NAME_TYPE_HOST_NAME = 0

/** The size in bytes of the largest request that is read. */
internal const val MAX_REQUEST_SIZE = 1 shl 16

/** The size in bytes of the largest authenticator that is made or read. */
internal const val MAX_AUTHENTICATOR_SIZE = 1 shl 18

/** Encodes [value] in [size] bytes, the most significant first. */
internal fun uint(size: Int, value: Int): ByteArray = ByteArray(size) { (value ushr (8 * (size - 1 - it))).toByte() }

/**
 * Encodes [body] with its length in [size] bytes before it.
 *
 * @throws MessageTooLargeException if the length does not fit in [size] bytes
 */
internal fun prefixed(size: Int, body: ByteArray): ByteArray {
    if (body.size >= 1 shl (8 * size)) throw MessageTooLargeException()
    return uint(size, body.size) + body
}

/** Encodes a handshake message: type, 24-bit length and body (RFC 8446 section 4). */
internal fun handshake(type: Int, body: ByteArray): ByteArray = uint(1, type) + prefixed(3, body)

private fun concat(parts: List<ByteArray>): ByteArray {
    val out = ByteArray(parts.sumOf { it.size })
    var position = 0
    for (part in parts) {
        part.copyInto(out, position)
        position += part.size
    }
    return out
}

/** Reads [data] from the start. A read past the end is a malformed [part] of the message. */
internal class Reader(private val data: ByteArray, private val part: String) {
    private var position = 0

    val isEmpty: Boolean get() = position == data.size

    fun fail(): Nothing = throw MalformedMessageException(part)

    fun check(condition: Boolean) {
        if (!condition) fail()
    }

    fun bytes(size: Int): ByteArray {
        check(size <= data.size - position)
        position += size
        return data.copyOfRange(position - size, position)
    }

    fun uint(size: Int): Int = bytes(size).fold(0) { value, byte -> (value shl 8) or (byte.toInt() and 0xff) }

    fun prefixed(size: Int): ByteArray = bytes(uint(size))

    /** Reads a handshake message of [type]. Returns the whole message and its body. */
    fun handshake(type: Int): Pair<ByteArray, ByteArray> {
        val start = position
        check(uint(1) == type)
        val body = prefixed(3)
        return data.copyOfRange(start, position) to body
    }
}

/** The type of a request made by [role] (RFC 9261 section 4). */
internal fun requestType(role: Role): Int =
    if (role == Role.CLIENT) TYPE_CLIENT_CERTIFICATE_REQUEST else TYPE_CERTIFICATE_REQUEST

/** The content of a CertificateRequest or ClientCertificateRequest message. */
internal class RequestMessage(val context: ByteArray, val schemes: List<Int>, val serverName: String?) {

    /**
     * Encodes the request of an endpoint with [role] (RFC 9261 section 4). signature_algorithms is
     * mandatory (RFC 9261 section 7.1).
     */
    fun encode(role: Role): ByteArray {
        // RFC 8446 section 4.2.3.
        var extensions = uint(2, EXTENSION_SIGNATURE_ALGORITHMS) +
            prefixed(2, prefixed(2, concat(schemes.map { uint(2, it) })))
        if (serverName != null) {
            // RFC 6066 section 3.
            val name = uint(1, NAME_TYPE_HOST_NAME) + prefixed(2, serverName.toByteArray(Charsets.ISO_8859_1))
            extensions += uint(2, EXTENSION_SERVER_NAME) + prefixed(2, prefixed(2, name))
        }
        return handshake(requestType(role), prefixed(1, context) + prefixed(2, extensions))
    }

    companion object {
        /**
         * Decodes a request made by an endpoint of the role [sender]. Extensions it does not know
         * are ignored (RFC 9261 section 5.2.1). The exceptions are in the order of the checks.
         *
         * @throws MessageTooLargeException if [data] has more than [MAX_REQUEST_SIZE] bytes
         * @throws WrongRoleException if the first byte is the type of a request of the other role
         * @throws MalformedMessageException if the encoding is wrong, two extensions have one type, there
         *   is no signature scheme, or the server name is not one DNS host name or comes from a server
         */
        fun decode(data: ByteArray, sender: Role): RequestMessage {
            if (data.size > MAX_REQUEST_SIZE) throw MessageTooLargeException()
            if (data.isNotEmpty() && data[0].toInt() == requestType(sender.peer)) throw WrongRoleException()
            val message = Reader(data, "request")
            val body = Reader(message.handshake(requestType(sender)).second, "request")
            message.check(message.isEmpty)
            val context = body.prefixed(1)
            val extensions = Reader(body.prefixed(2), "request extensions")
            body.check(body.isEmpty)

            var schemes = emptyList<Int>()
            var serverName: String? = null
            val seen = HashSet<Int>()
            while (!extensions.isEmpty) {
                val type = extensions.uint(2)
                val content = extensions.prefixed(2)
                // RFC 8446 section 4.2: one extension of each type.
                extensions.check(seen.add(type))
                when (type) {
                    EXTENSION_SIGNATURE_ALGORITHMS -> schemes = decodeSchemes(content)
                    EXTENSION_SERVER_NAME -> {
                        // RFC 9261 section 4: in a ClientCertificateRequest only.
                        extensions.check(sender == Role.CLIENT)
                        serverName = decodeServerName(content)
                    }
                }
            }
            extensions.check(schemes.isNotEmpty())
            return RequestMessage(context, schemes, serverName)
        }

        private fun decodeSchemes(content: ByteArray): List<Int> {
            val extension = Reader(content, "signature_algorithms")
            val list = Reader(extension.prefixed(2), "signature_algorithms")
            extension.check(extension.isEmpty)
            val schemes = ArrayList<Int>()
            while (!list.isEmpty) schemes += list.uint(2)
            return schemes
        }

        private fun decodeServerName(content: ByteArray): String {
            val extension = Reader(content, "server_name")
            val list = Reader(extension.prefixed(2), "server_name")
            extension.check(extension.isEmpty)
            list.check(list.uint(1) == NAME_TYPE_HOST_NAME)
            val name = list.prefixed(2).toString(Charsets.ISO_8859_1)
            list.check(list.isEmpty && isHostName(name))
            return name
        }
    }
}

/**
 * Whether [name] can be a host_name of RFC 6066 section 3: a DNS host name without a trailing dot.
 * Its labels are those of RFC 1123 section 2.1: 1 to 63 letters, digits and hyphens, with no hyphen
 * at either end. The last label is not all digits, so an IPv4 address is not a name.
 */
internal fun isHostName(name: String): Boolean {
    val labels = name.split('.')
    return name.length <= 253 &&
        labels.all { label ->
            label.length in 1..63 && label.first() != '-' && label.last() != '-' &&
                label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
        } &&
        !labels.last().all { it in '0'..'9' }
}

/** Encodes a Certificate message without extensions (RFC 8446 section 4.4.2). */
internal fun encodeCertificate(context: ByteArray, chain: List<ByteArray>): ByteArray = handshake(
    TYPE_CERTIFICATE,
    prefixed(1, context) + prefixed(3, concat(chain.map { prefixed(3, it) + uint(2, 0) })),
)

/** Encodes a CertificateVerify message (RFC 8446 section 4.4.3). */
internal fun encodeCertificateVerify(scheme: Int, signature: ByteArray): ByteArray =
    handshake(TYPE_CERTIFICATE_VERIFY, uint(2, scheme) + prefixed(2, signature))

/** The Certificate and CertificateVerify messages of an authenticator, and what they hold. */
internal class Proof(
    val certificate: ByteArray,
    val certificateVerify: ByteArray,
    val context: ByteArray,
    val chain: List<ByteArray>,
    val scheme: Int,
    val signature: ByteArray,
)

/** A decoded authenticator. An empty authenticator (RFC 9261 section 6) has no [proof]. */
internal class AuthenticatorMessage(val proof: Proof?, val finished: ByteArray) {
    companion object {
        /**
         * Decodes an authenticator: Certificate, CertificateVerify and Finished (RFC 9261 section
         * 5.2.4), or Finished alone (section 6). The length of the Finished value is not checked here.
         *
         * @throws MessageTooLargeException if [data] has more than [MAX_AUTHENTICATOR_SIZE] bytes
         * @throws MalformedMessageException if the encoding is wrong, or the Certificate message has no
         *   certificate or an extension in an entry
         */
        fun decode(data: ByteArray): AuthenticatorMessage {
            if (data.size > MAX_AUTHENTICATOR_SIZE) throw MessageTooLargeException()
            val message = Reader(data, "authenticator")
            val proof = if (data.isNotEmpty() && data[0].toInt() == TYPE_FINISHED) null else decodeProof(message)
            val finished = message.handshake(TYPE_FINISHED).second
            message.check(message.isEmpty)
            return AuthenticatorMessage(proof, finished)
        }

        /**
         * The requests of this SDK ask for no extension that a certificate entry can carry, so an
         * entry with one is refused (RFC 9261 section 5.2.1).
         */
        private fun decodeProof(message: Reader): Proof {
            val (certificate, certificateBody) = message.handshake(TYPE_CERTIFICATE)
            val body = Reader(certificateBody, "Certificate")
            val context = body.prefixed(1)
            val list = Reader(body.prefixed(3), "Certificate")
            body.check(body.isEmpty && !list.isEmpty)
            val chain = ArrayList<ByteArray>()
            while (!list.isEmpty) {
                val entry = list.prefixed(3)
                list.check(entry.isNotEmpty() && list.uint(2) == 0)
                chain += entry
            }

            val (certificateVerify, verifyBody) = message.handshake(TYPE_CERTIFICATE_VERIFY)
            val verify = Reader(verifyBody, "CertificateVerify")
            val scheme = verify.uint(2)
            val signature = verify.prefixed(2)
            verify.check(verify.isEmpty)
            return Proof(certificate, certificateVerify, context, chain, scheme, signature)
        }
    }
}
