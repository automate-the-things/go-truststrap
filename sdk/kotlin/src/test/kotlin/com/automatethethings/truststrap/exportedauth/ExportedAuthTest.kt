package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.AlreadyAnsweredException
import com.automatethethings.truststrap.error.CertificateRejectedException
import com.automatethethings.truststrap.error.ContextMismatchException
import com.automatethethings.truststrap.error.ContextReusedException
import com.automatethethings.truststrap.error.ExportedAuthException
import com.automatethethings.truststrap.error.FinishedMismatchException
import com.automatethethings.truststrap.error.InvalidCertificateException
import com.automatethethings.truststrap.error.InvalidServerNameException
import com.automatethethings.truststrap.error.InvalidSignatureException
import com.automatethethings.truststrap.error.KeyMismatchException
import com.automatethethings.truststrap.error.MalformedMessageException
import com.automatethethings.truststrap.error.MessageTooLargeException
import com.automatethethings.truststrap.error.NoCertificatesException
import com.automatethethings.truststrap.error.NoCommonSchemeException
import com.automatethethings.truststrap.error.PeerDeclinedException
import com.automatethethings.truststrap.error.SchemeNotAllowedException
import com.automatethethings.truststrap.error.SigningFailedException
import com.automatethethings.truststrap.error.TooManyRequestsException
import com.automatethethings.truststrap.error.WrongRoleException
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.assertThrows
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame

class ExportedAuthTest {
    private val accept = CertificateValidator {}

    @BeforeEach
    fun providers() = installBouncyCastle()

    /** Makes the messages after Certificate for a peer that does not check what it sends. */
    private fun forge(
        sender: ExportedAuthConnection,
        request: AuthenticatorRequest,
        chain: List<ByteArray>,
        signature: ByteArray? = null,
        scheme: SignatureScheme = P256,
    ): ByteArray {
        val message = request.toByteArray()
        val certificate = encodeCertificate(request.context, chain)
        val signed = signature
            ?: scheme.sign(identity(scheme).key, signedContent(sender.transcript(sender.role, message, certificate)))
        val verify = encodeCertificateVerify(scheme.value, signed)
        val finished = sender.finished(sender.role, sender.transcript(sender.role, message, certificate, verify))
        return certificate + verify + handshake(TYPE_FINISHED, finished)
    }

    @TestFactory
    fun `round trip of every scheme in both roles`() = SignatureScheme.entries.flatMap { scheme ->
        Role.entries.map { role ->
            DynamicTest.dynamicTest("$scheme $role") {
                val ends = endpoints(scheme, suite = 0x1302)
                val request = ends.of(role.peer).newRequest()
                val answer = ends.of(role).parseRequest(request.toByteArray())
                    .authenticate(identity(scheme).chain, identity(scheme).key)
                assertContentEquals(request.context, authenticatorContext(answer))
                val proven = request.verify(answer, accept)
                assertEquals(scheme, proven.scheme)
                assertEquals(identity(scheme).chain, proven.chain)
            }
        }
    }

    @Test
    fun `an authenticator of another connection is refused`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val other = endpoints(secret = "other").server
        val answer = other.parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
        assertThrows<FinishedMismatchException> { request.verify(answer, accept) }
        val empty = endpoints(secret = "third").server.parseRequest(request.toByteArray()).decline()
        assertThrows<FinishedMismatchException> { request.verify(empty, accept) }

        // The signature is bound to the connection too, not only the Finished value.
        val signature = AuthenticatorMessage.decode(answer).proof!!.signature
        val relayed = forge(ends.server, request, identity().chain.map { it.encoded }, signature)
        assertThrows<InvalidSignatureException> { request.verify(relayed, accept) }

        // None of them was an answer.
        val good = ends.server.parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
        request.verify(good, accept)
    }

    @Test
    fun `an authenticator or request of the other role is refused`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val answer = forge(ends.client, request, identity().chain.map { it.encoded })
        assertThrows<FinishedMismatchException> { request.verify(answer, accept) }
        assertThrows<WrongRoleException> { ends.client.parseRequest(request.toByteArray()) }
        assertThrows<WrongRoleException> { ends.server.parseRequest(ends.server.newRequest().toByteArray()) }
    }

    @Test
    fun `a context is fresh and used once`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        assertEquals(32, request.context.size)
        assertFalse(request.context.contentEquals(ends.client.newRequest().context))
        assertThrows<ContextReusedException> { ends.client.newRequest(request.context, null) }

        val peerRequest = ends.server.parseRequest(request.toByteArray())
        val again = ends.server.parseRequest(request.toByteArray())
        peerRequest.authenticate(identity().chain, identity().key)
        assertThrows<ContextReusedException> { peerRequest.decline() }
        assertThrows<ContextReusedException> { again.authenticate(identity().chain, identity().key) }
        // Across both directions.
        assertThrows<ContextReusedException> { ends.server.newRequest(request.context, null) }
    }

    @Test
    fun `a connection has a limit of contexts`() {
        val client = endpoints().client
        repeat(ExportedAuthConnection.MAX_CONTEXTS) { client.useContext(uint(4, it)) }
        assertThrows<TooManyRequestsException> { client.newRequest() }
    }

    @Test
    fun `a request takes one answer`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val answer = ends.server.parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
        val calls = Callable { runCatching { request.verify(answer, accept) } }
        val pool = Executors.newFixedThreadPool(8)
        val results = try {
            pool.invokeAll(List(16) { calls }).map { it.get() }
        } finally {
            pool.shutdown()
        }
        assertEquals(1, results.count { it.isSuccess })
        assertEquals(15, results.count { it.exceptionOrNull() is AlreadyAnsweredException })
    }

    @Test
    fun `the validator decides on the chain`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val answer = ends.server.parseRequest(request.toByteArray())
            .authenticate(identity().chain + identity(SignatureScheme.ED25519).chain, identity().key)
        val refusal = IllegalStateException("unknown issuer")
        val error = assertThrows<CertificateRejectedException> {
            request.verify(answer) { chain ->
                assertEquals(identity().chain + identity(SignatureScheme.ED25519).chain, chain)
                throw refusal
            }
        }
        assertSame(refusal, error.cause)
        assertThrows<AlreadyAnsweredException> { request.verify(answer, accept) }
    }

    @Test
    fun `a peer can decline`() {
        val ends = endpoints()
        val request = ends.server.newRequest()
        val empty = ends.client.parseRequest(request.toByteArray()).decline()
        assertNull(authenticatorContext(empty))
        assertThrows<PeerDeclinedException> { request.verify(empty, accept) }
        assertThrows<AlreadyAnsweredException> { request.verify(empty, accept) }
    }

    @Test
    fun `an answer to another request is refused`() {
        val ends = endpoints()
        val first = ends.client.newRequest()
        val second = ends.client.newRequest()
        val answer = ends.server.parseRequest(first.toByteArray()).authenticate(identity().chain, identity().key)
        assertThrows<ContextMismatchException> { second.verify(answer, accept) }
    }

    @Test
    fun `a scheme outside the list is refused before the signature`() {
        val request = endpoints().client.newRequest()
        val sender = endpoints(P256, SignatureScheme.ED25519).server
        val answer = forge(sender, request, listOf(byteArrayOf(1)), ByteArray(1), SignatureScheme.ED25519)
        assertEquals(0x0807, assertThrows<SchemeNotAllowedException> { request.verify(answer, accept) }.scheme)
    }

    @Test
    fun `a scheme must fit the key`() {
        val p384 = SignatureScheme.ECDSA_SECP384R1_SHA384
        val ends = endpoints(P256, p384)
        val request = ends.client.newRequest()
        // The right signature of a P-256 key, under the P-384 scheme.
        val chain = identity().chain.map { it.encoded }
        val content = signedContent(
            ends.server.transcript(Role.SERVER, request.toByteArray(), encodeCertificate(request.context, chain)),
        )
        val answer = forge(ends.server, request, chain, p384.sign(identity().key, content), p384)
        assertThrows<InvalidSignatureException> { request.verify(answer, accept) }
    }

    @Test
    fun `every changed byte is refused`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val answer = ends.server.parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
        for (i in answer.indices) {
            val changed = answer.copyOf()
            changed[i] = (changed[i].toInt() xor 1).toByte()
            assertThrows<ExportedAuthException>("byte $i") { request.verify(changed, accept) }
        }
        for (size in answer.indices) {
            assertThrows<MalformedMessageException> { request.verify(answer.copyOf(size), accept) }
        }
        assertThrows<MalformedMessageException> { request.verify(answer + 0, accept) }
        assertThrows<MessageTooLargeException> { request.verify(ByteArray(MAX_AUTHENTICATOR_SIZE + 1), accept) }
        request.verify(answer, accept)
    }

    @Test
    fun `a certificate is one DER certificate`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val der = identity().certificate.encoded
        val pem = "-----BEGIN CERTIFICATE-----\n${java.util.Base64.getMimeEncoder().encodeToString(der)}\n-----END CERTIFICATE-----\n"
        for (bad in listOf(byteArrayOf(1, 2, 3), der + 0, pem.toByteArray())) {
            assertThrows<InvalidCertificateException> {
                request.verify(forge(ends.server, request, listOf(bad)), accept)
            }
        }
    }

    @TestFactory
    fun `key usage`() = listOf(
        Triple("no extension", null, true),
        Triple("digitalSignature", DIGITAL_SIGNATURE, true),
        Triple("keyAgreement", KEY_AGREEMENT, false),
        Triple("no bits", byteArrayOf(3, 1, 0), false),
        Triple("zero bits", byteArrayOf(3, 2, 0, 0), false),
    ).map { (name, usage, allowed) ->
        DynamicTest.dynamicTest(name) {
            val pair = java.security.KeyPair(identity().certificate.publicKey, identity().key)
            val id = newIdentity(pair, usage)
            val ends = endpoints()
            val request = ends.client.newRequest()
            val peerRequest = ends.server.parseRequest(request.toByteArray())
            val forged = forge(ends.server, request, id.chain.map { it.encoded })
            if (allowed) {
                peerRequest.authenticate(id.chain, id.key)
                request.verify(forged, accept)
            } else {
                assertThrows<InvalidCertificateException> { peerRequest.authenticate(id.chain, id.key) }
                assertThrows<InvalidCertificateException> { request.verify(forged, accept) }
            }
        }
    }

    @Test
    fun `a failed answer leaves the request open`() {
        val ends = endpoints()
        val request = ends.client.newRequest()
        val peerRequest = ends.server.parseRequest(request.toByteArray())
        val ed25519 = identity(SignatureScheme.ED25519)
        assertThrows<NoCertificatesException> { peerRequest.authenticate(emptyList(), identity().key) }
        assertThrows<NoCommonSchemeException> { peerRequest.authenticate(ed25519.chain, ed25519.key) }
        assertThrows<KeyMismatchException> { peerRequest.authenticate(identity().chain, newKey(P256).private) }
        assertThrows<SigningFailedException> { peerRequest.authenticate(identity().chain, ed25519.key) }
        val long = List(MAX_AUTHENTICATOR_SIZE / identity().certificate.encoded.size + 1) { identity().certificate }
        assertThrows<MessageTooLargeException> { peerRequest.authenticate(long, identity().key) }
        request.verify(peerRequest.authenticate(identity().chain, identity().key), accept)
    }

    @Test
    fun `server names`() {
        val ends = endpoints()
        val long = "a".repeat(63)
        for (name in listOf("other.example", "localhost", "xn--e1afmkfd.example", "A-1.example", "1.example", "$long.example")) {
            assertEquals(name, ends.server.parseRequest(ends.client.newRequest(name).toByteArray()).serverName)
        }
        assertThrows<InvalidServerNameException> { ends.server.newRequest("other.example") }
        for (name in listOf(
            "", ".", "dot.example.", "192.0.2.1", "192.0.2.01", "2001:db8::1", "a b", "é.example", "a".repeat(254),
            "../peer", "a..example", ".example", "${long}a.example", "-a.example", "a-.example", "a_b.example",
            "*.example", "a.example:443", "a\u0000.example", "a.".repeat(126) + "aa",
        )) {
            assertThrows<InvalidServerNameException>(name) { ends.client.newRequest(name) }
            // The same name from a peer that does not check it.
            val message = RequestMessage(byteArrayOf(1), listOf(P256.value), name).encode(Role.CLIENT)
            assertThrows<MalformedMessageException>(name) { ends.server.parseRequest(message) }
        }
    }

    @Test
    fun `malformed requests are refused`() {
        val server = endpoints().server
        val schemes = uint(2, 13) + prefixed(2, prefixed(2, uint(2, P256.value)))
        val name = uint(2, 0) + prefixed(2, prefixed(2, uint(1, 0) + prefixed(2, "a.example".toByteArray())))
        fun message(extensions: ByteArray, type: Int = TYPE_CLIENT_CERTIFICATE_REQUEST) =
            handshake(type, prefixed(1, byteArrayOf(1)) + prefixed(2, extensions))

        // An unknown extension and an unknown scheme are not errors.
        val unknown = uint(2, 13) + prefixed(2, prefixed(2, uint(2, 0x0a0a) + uint(2, P256.value)))
        assertEquals(listOf(0x0a0a, P256.value), server.parseRequest(message(uint(2, 99) + prefixed(2, byteArrayOf(1)) + unknown)).schemes)

        val good = message(schemes + name)
        assertNotNull(server.parseRequest(good))
        for (size in good.indices) assertThrows<MalformedMessageException> { server.parseRequest(good.copyOf(size)) }
        for (bad in listOf(
            good + 0,
            message(name),
            message(ByteArray(0)),
            message(schemes + schemes),
            message(uint(2, 13) + prefixed(2, prefixed(2, ByteArray(0)))),
            message(uint(2, 13) + prefixed(2, prefixed(2, ByteArray(3)))),
            message(schemes, TYPE_FINISHED),
        )) {
            assertThrows<MalformedMessageException> { server.parseRequest(bad) }
        }
        // server_name in the request of a server.
        assertThrows<MalformedMessageException> {
            endpoints().client.parseRequest(message(schemes + name, TYPE_CERTIFICATE_REQUEST))
        }
        assertThrows<MessageTooLargeException> { server.parseRequest(ByteArray(MAX_REQUEST_SIZE + 1)) }
    }
}
