package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.ContextReusedException
import com.automatethethings.truststrap.error.HandshakeIncompleteException
import com.automatethethings.truststrap.error.InvalidServerNameException
import com.automatethethings.truststrap.error.NoExporterException
import com.automatethethings.truststrap.error.NoSchemesException
import com.automatethethings.truststrap.error.NotTls13Exception
import com.automatethethings.truststrap.error.TooManyRequestsException
import com.automatethethings.truststrap.error.UnsupportedCipherSuiteException
import com.automatethethings.truststrap.error.UnsupportedSchemeException
import java.lang.reflect.InvocationTargetException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket

/** The TLS role of an endpoint. */
enum class Role {
    /** The endpoint that opened the TLS connection. */
    CLIENT,

    /** The endpoint that accepted the TLS connection. */
    SERVER;

    internal val peer: Role get() = if (this == CLIENT) SERVER else CLIENT
}

/**
 * The exporter of a TLS 1.3 connection (RFC 8446 section 7.5), computed from its
 * exporter_master_secret and never from the early_exporter_master_secret.
 */
fun interface TlsExporter {
    /**
     * Returns [length] bytes for [label] and [context]. The SDK always gives an empty [context]. An
     * exception, or a result of another length, makes [ExportedAuthConnection.fromExporter] throw
     * [NoExporterException]. That function makes four calls, two for each role. The SDK copies the
     * result and does not clear the returned array.
     */
    fun export(label: String, context: ByteArray, length: Int): ByteArray
}

/** The hash of the cipher suite, which RFC 9261 section 5.1 calls the authenticator hash. */
internal enum class AuthenticatorHash(val digest: String, val mac: String, val size: Int) {
    SHA256("SHA-256", "HmacSHA256", 32),
    SHA384("SHA-384", "HmacSHA384", 48),
}

/** The cipher suites of RFC 8446 appendix B.4. */
internal enum class CipherSuite(val value: Int, val hash: AuthenticatorHash) {
    TLS_AES_128_GCM_SHA256(0x1301, AuthenticatorHash.SHA256),
    TLS_AES_256_GCM_SHA384(0x1302, AuthenticatorHash.SHA384),
    TLS_CHACHA20_POLY1305_SHA256(0x1303, AuthenticatorHash.SHA256),
    TLS_AES_128_CCM_SHA256(0x1304, AuthenticatorHash.SHA256),
    TLS_AES_128_CCM_8_SHA256(0x1305, AuthenticatorHash.SHA256),
}

/**
 * The local endpoint of one TLS 1.3 connection, which makes and checks the exported authenticators
 * of RFC 9261. With one, a peer proves that it holds the private key of a further certificate, and
 * the proof is bound to the connection.
 *
 * One side makes a request with [newRequest] and sends its bytes to the peer. The peer reads them
 * with [parseRequest] and answers with [PeerAuthenticatorRequest.authenticate] or
 * [PeerAuthenticatorRequest.decline]. The first side checks the answer with
 * [AuthenticatorRequest.verify]. The application carries the messages, on the TLS connection itself or
 * on a channel that is as secure.
 *
 * Every authenticator answers a request. The spontaneous server authenticators of RFC 9261 section 3
 * are neither made nor accepted.
 *
 * Make one with [fromSocket], [fromEngine] or [fromExporter]. It remembers the request contexts used on
 * the connection, so make one for a TLS connection and keep it as long as that connection. Two of them
 * for one TLS connection do not know each other's contexts.
 *
 * It holds secrets that are derived from the TLS connection, and has no function that clears them. Drop
 * it when the TLS connection closes. It is safe for concurrent use.
 */
class ExportedAuthConnection private constructor(
    internal val role: Role,
    internal val schemes: List<SignatureScheme>,
    private val hash: AuthenticatorHash,
    private val keys: Map<Role, Keys>,
) {
    /** The exporter values for the authenticators that one role sends (RFC 9261 section 5.1). */
    private class Keys(val handshakeContext: ByteArray, val finishedKey: ByteArray)

    private val contexts = HashSet<String>()

    /**
     * Makes a request with a fresh random context. It asks for the schemes of the connection. The
     * context counts towards [MAX_CONTEXTS], also if the peer never answers.
     *
     * [serverName] is the DNS host name whose certificate a client asks for. It guides the choice of
     * the server and is not checked against the certificate: that is part of the
     * [CertificateValidator]. Only a client may set it. An empty string, an IP address or a name with a
     * trailing dot is refused, and an internationalized name must be in its ASCII form. With null, the
     * default, the request has no server name.
     *
     * A DNS host name has at most 253 characters. Its labels have 1 to 63 letters, digits and hyphens,
     * with no hyphen at either end, and the last label is not all digits.
     *
     * The exceptions are in the order of the checks. A refused [serverName] uses no context.
     *
     * @throws InvalidServerNameException if [serverName] is not a DNS host name, or a server sets one
     * @throws TooManyRequestsException if the connection has used [MAX_CONTEXTS] contexts
     */
    @JvmOverloads
    fun newRequest(serverName: String? = null): AuthenticatorRequest {
        // RFC 9261 section 4: the context is unique on the connection and unpredictable to the peer.
        val context = ByteArray(CONTEXT_SIZE)
        SecureRandom().nextBytes(context)
        return newRequest(context, serverName)
    }

    internal fun newRequest(context: ByteArray, serverName: String?): AuthenticatorRequest {
        if (serverName != null && (role != Role.CLIENT || !isHostName(serverName))) throw InvalidServerNameException()
        val message = RequestMessage(context, schemes.map { it.value }, serverName).encode(role)
        useContext(context)
        return AuthenticatorRequest(this, context, message)
    }

    /**
     * Reads a request of the peer, and copies [data]. It reads the extensions signature_algorithms and
     * server_name, and ignores the content of all others. Whether the context was already used is checked
     * when the request is answered, not here.
     *
     * The exceptions are in the order of the checks, and the first fault found decides.
     *
     * @throws com.automatethethings.truststrap.error.MessageTooLargeException if [data] has more than
     *   65536 bytes
     * @throws com.automatethethings.truststrap.error.WrongRoleException if an endpoint of the local role
     *   made the request, for example if a request of the local endpoint comes back. The first byte, the
     *   message type, decides this, also when the rest is malformed
     * @throws com.automatethethings.truststrap.error.MalformedMessageException if [data] does not have
     *   the encoding of RFC 9261, has two extensions of one type, has no signature scheme, or has a
     *   server name that is not one DNS host name as [newRequest] describes it, or comes from a server
     */
    fun parseRequest(data: ByteArray): PeerAuthenticatorRequest {
        val message = data.copyOf()
        return PeerAuthenticatorRequest(this, message, RequestMessage.decode(message, role.peer))
    }

    /**
     * Returns Hash(Handshake Context || messages), the hashed transcript of RFC 9261 sections 5.2.2,
     * 5.2.3 and 6, for an authenticator sent by [sender].
     */
    internal fun transcript(sender: Role, vararg messages: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance(hash.digest)
        digest.update(keys.getValue(sender).handshakeContext)
        messages.forEach(digest::update)
        return digest.digest()
    }

    /** Returns HMAC(Finished MAC Key, transcript), the Finished value of RFC 9261 sections 5.2.3 and 6. */
    internal fun finished(sender: Role, transcript: ByteArray): ByteArray {
        val mac = Mac.getInstance(hash.mac)
        mac.init(SecretKeySpec(keys.getValue(sender).finishedKey, hash.mac))
        return mac.doFinal(transcript)
    }

    /** Returns the Finished value of an empty authenticator (RFC 9261 section 6). */
    internal fun emptyFinished(sender: Role, request: ByteArray, context: ByteArray): ByteArray =
        finished(sender, transcript(sender, request, encodeCertificate(context, emptyList())))

    /**
     * Records that a context is used. RFC 9261 section 4 makes it unique across the requests of both
     * directions, and section 5.2 forbids a second authenticator for it.
     *
     * @throws ContextReusedException if the context is recorded, also when the limit is reached
     * @throws TooManyRequestsException if [MAX_CONTEXTS] other contexts are recorded
     */
    internal fun useContext(context: ByteArray): Unit = synchronized(contexts) {
        val key = contextKey(context)
        if (key in contexts) throw ContextReusedException()
        if (contexts.size >= MAX_CONTEXTS) throw TooManyRequestsException()
        contexts += key
    }

    /** Forgets a context for which no authenticator was made. */
    internal fun releaseContext(context: ByteArray): Unit = synchronized(contexts) { contexts -= contextKey(context) }

    /** A digest, so that a long context of a peer does not take more memory. */
    private fun contextKey(context: ByteArray) = MessageDigest.getInstance("SHA-256").digest(context).toHex()

    companion object {
        /**
         * The number of request contexts, of both directions together, that one connection accepts.
         * A context counts from the time [newRequest] makes it or the peer's request is answered, and
         * as long as the [ExportedAuthConnection] exists. While an answer is made its context counts, and
         * if that fails it no longer does. [parseRequest] alone does not count. The limit bounds the
         * memory for contexts.
         */
        const val MAX_CONTEXTS = 1 shl 14

        private const val CONTEXT_SIZE = 32
        private const val TLS_1_3 = 0x0304

        // Android API level 31. The SDK is a JVM library, so it finds them by reflection.
        private const val ANDROID_SOCKETS = "android.net.ssl.SSLSockets"
        private const val ANDROID_ENGINES = "android.net.ssl.SSLEngines"

        /**
         * Returns the endpoint of an established TLS connection. Complete the handshake before the
         * call. The role is that of [socket], which is not kept.
         *
         * [schemes] are the signature schemes the caller's policy allows, in order of preference. A
         * request asks for them, an answer is signed with one of them, and an authenticator signed with
         * another is refused. There is no default. The list is copied.
         *
         * It needs the exporter of Android API level 31 and throws [NoExporterException] on a
         * platform without it, the JDK included. There, use [fromExporter] with the exporter of the
         * TLS library.
         *
         * The exceptions are in the order of the checks, and the first fault found decides.
         * [NoExporterException] is there twice: the platform is checked first, and the exporter is used
         * last.
         *
         * @throws NoExporterException if the platform has no exporter
         * @throws HandshakeIncompleteException if the TLS session is not established
         * @throws NotTls13Exception if the connection is not a TLS 1.3 connection
         * @throws UnsupportedCipherSuiteException if the cipher suite is not one of RFC 8446 appendix B.4
         * @throws NoSchemesException if [schemes] is empty
         * @throws UnsupportedSchemeException if [schemes] has a scheme that no installed security provider
         *   implements
         * @throws NoExporterException if the exporter fails or gives no value, for example because the
         *   connection is closed, or gives a wrong number of bytes
         */
        @JvmStatic
        fun fromSocket(socket: SSLSocket, schemes: List<SignatureScheme>): ExportedAuthConnection =
            fromSocket(socket, schemes, ANDROID_SOCKETS)

        internal fun fromSocket(socket: SSLSocket, schemes: List<SignatureScheme>, platformClass: String) =
            fromPlatform(
                platformExporter(platformClass, SSLSocket::class.java, socket),
                socket.useClientMode, schemes, socket::getSession,
            )

        /**
         * Returns the endpoint of an established TLS connection of an [SSLEngine]. The rules, the
         * meaning of [schemes], and the exceptions and their order are those of [fromSocket]. The role is
         * that of [engine], which is not kept.
         *
         * @throws NoExporterException if the platform has no exporter
         * @throws HandshakeIncompleteException if the TLS session is not established
         * @throws NotTls13Exception if the connection is not a TLS 1.3 connection
         * @throws UnsupportedCipherSuiteException if the cipher suite is not one of RFC 8446 appendix B.4
         * @throws NoSchemesException if [schemes] is empty
         * @throws UnsupportedSchemeException if [schemes] has a scheme that no installed security provider
         *   implements
         * @throws NoExporterException if the exporter fails or gives no value, for example because the
         *   connection is closed, or gives a wrong number of bytes
         */
        @JvmStatic
        fun fromEngine(engine: SSLEngine, schemes: List<SignatureScheme>): ExportedAuthConnection =
            fromEngine(engine, schemes, ANDROID_ENGINES)

        internal fun fromEngine(engine: SSLEngine, schemes: List<SignatureScheme>, platformClass: String) =
            fromPlatform(
                platformExporter(platformClass, SSLEngine::class.java, engine),
                engine.useClientMode, schemes, engine::getSession,
            )

        private fun fromPlatform(
            exporter: TlsExporter,
            clientMode: Boolean,
            schemes: List<SignatureScheme>,
            session: () -> SSLSession,
        ): ExportedAuthConnection {
            val established = session()
            when (val protocol = established.protocol) {
                "TLSv1.3" -> Unit
                "NONE" -> throw HandshakeIncompleteException()
                else -> throw NotTls13Exception(protocol)
            }
            val suite = CipherSuite.entries.find { it.name == established.cipherSuite }
                ?: throw UnsupportedCipherSuiteException(established.cipherSuite)
            return fromExporter(if (clientMode) Role.CLIENT else Role.SERVER, schemes, TLS_1_3, suite.value, exporter)
        }

        /**
         * Returns the endpoint of a TLS 1.3 connection that is known by its exporter, for a TLS
         * library other than the platform's. The handshake must be complete: a server must have
         * verified the client's Finished message (RFC 9261 section 9). The function cannot check this,
         * so the caller vouches for it.
         *
         * [role] is the role of the local endpoint. [schemes] are the signature schemes the caller's
         * policy allows, as for [fromSocket]. [version] is the negotiated protocol version, which must
         * be 0x0304, and [cipherSuite] the negotiated suite, both as numbers of the TLS registries. The
         * [exporter] is called before the function returns and is not kept.
         *
         * The exceptions are in the order of the checks, and the first fault found decides. The
         * [exporter] is called only when the other parameters are right.
         *
         * @throws NoSchemesException if [schemes] is empty
         * @throws UnsupportedSchemeException if [schemes] has a scheme that no installed security provider
         *   implements
         * @throws NotTls13Exception if [version] is not 0x0304
         * @throws UnsupportedCipherSuiteException if [cipherSuite] is not one of RFC 8446 appendix B.4
         * @throws NoExporterException if [exporter] throws an exception or returns a wrong number of bytes
         */
        @JvmStatic
        fun fromExporter(
            role: Role,
            schemes: List<SignatureScheme>,
            version: Int,
            cipherSuite: Int,
            exporter: TlsExporter,
        ): ExportedAuthConnection {
            val allowed = schemes.toList()
            if (allowed.isEmpty()) throw NoSchemesException()
            allowed.find { !it.isSupported }?.let { throw UnsupportedSchemeException(it.name) }
            if (version != TLS_1_3) throw NotTls13Exception("version 0x${version.toString(16)}")
            val hash = CipherSuite.entries.find { it.value == cipherSuite }?.hash
                ?: throw UnsupportedCipherSuiteException("0x${cipherSuite.toString(16)}")

            val keys = Role.entries.associateWith { sender ->
                // The role in the label is the role of the endpoint that sends the authenticator.
                val name = if (sender == Role.CLIENT) "client" else "server"
                Keys(
                    export(exporter, "EXPORTER-$name authenticator handshake context", hash.size),
                    export(exporter, "EXPORTER-$name authenticator finished key", hash.size),
                )
            }
            return ExportedAuthConnection(role, allowed, hash, keys)
        }

        /** RFC 9261 section 5.1: the context_value is empty and the length is that of the hash. */
        private fun export(exporter: TlsExporter, label: String, length: Int): ByteArray {
            val value = try {
                exporter.export(label, ByteArray(0), length)
            } catch (e: NoExporterException) {
                throw e
            } catch (e: Exception) {
                throw NoExporterException("the exporter failed", e)
            }
            if (value.size != length) throw NoExporterException("it returned ${value.size} bytes, want $length")
            return value.copyOf()
        }

        /** Finds `static byte[] exportKeyingMaterial(connection, label, context, length)`. */
        private fun <T : Any> platformExporter(className: String, type: Class<T>, connection: T): TlsExporter {
            val method = try {
                Class.forName(className).getMethod(
                    "exportKeyingMaterial",
                    type, String::class.java, ByteArray::class.java, Int::class.javaPrimitiveType,
                )
            } catch (e: ReflectiveOperationException) {
                throw NoExporterException("the platform has none (Android has one from API level 31)", e)
            }
            return TlsExporter { label, context, length ->
                val value = try {
                    method.invoke(null, connection, label, context, length)
                } catch (e: InvocationTargetException) {
                    throw NoExporterException("the exporter of the platform failed", e.targetException)
                }
                // Android returns null when the handshake is not complete or the connection is closed.
                value as? ByteArray ?: throw NoExporterException("the connection is not open")
            }
        }
    }
}
