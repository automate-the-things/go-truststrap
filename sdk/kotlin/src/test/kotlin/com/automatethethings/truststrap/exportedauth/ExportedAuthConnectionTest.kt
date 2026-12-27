package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.HandshakeIncompleteException
import com.automatethethings.truststrap.error.NoExporterException
import com.automatethethings.truststrap.error.NoSchemesException
import com.automatethethings.truststrap.error.NotTls13Exception
import com.automatethethings.truststrap.error.UnsupportedCipherSuiteException
import com.automatethethings.truststrap.error.UnsupportedSchemeException
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.InetAddress
import java.security.KeyStore
import java.security.Security
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ExportedAuthConnectionTest {
    private val schemes = listOf(P256)
    private val platform = FakePlatform::class.java.name

    @BeforeEach
    fun providers() = installBouncyCastle()

    private fun tlsContext(): SSLContext {
        val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        store.setKeyEntry("peer", identity().key, CharArray(0), arrayOf(identity().certificate))
        store.setCertificateEntry("trusted", identity().certificate)
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, CharArray(0)) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trust.trustManagers, null) }
    }

    /** Runs [block] with both sockets of an established connection. */
    private fun withSockets(protocol: String, block: (client: SSLSocket, server: SSLSocket) -> Unit) {
        val context = tlsContext()
        val loopback = InetAddress.getLoopbackAddress()
        (context.serverSocketFactory.createServerSocket(0, 1, loopback) as SSLServerSocket).use { listener ->
            val accepted = CompletableFuture.supplyAsync { (listener.accept() as SSLSocket).apply { startHandshake() } }
            (context.socketFactory.createSocket(loopback, listener.localPort) as SSLSocket).use { client ->
                client.soTimeout = 10_000
                client.enabledProtocols = arrayOf(protocol)
                client.startHandshake()
                accepted.get(10, TimeUnit.SECONDS).use { server -> block(client, server) }
            }
        }
    }

    @Test
    fun `a platform without an exporter is refused`() = withSockets("TLSv1.3") { client, _ ->
        assertThrows<NoExporterException> { ExportedAuthConnection.fromSocket(client, schemes) }
        val engine = SSLContext.getDefault().createSSLEngine()
        assertThrows<NoExporterException> { ExportedAuthConnection.fromEngine(engine, schemes) }
    }

    @Test
    fun `the exporter of the platform is used in both roles`() = withSockets("TLSv1.3") { client, server ->
        val clientEnd = ExportedAuthConnection.fromSocket(client, schemes, platform)
        val serverEnd = ExportedAuthConnection.fromSocket(server, schemes, platform)
        assertEquals(Role.CLIENT, clientEnd.role)
        assertEquals(Role.SERVER, serverEnd.role)
        for ((asks, answers) in listOf(clientEnd to serverEnd, serverEnd to clientEnd)) {
            val request = asks.newRequest()
            val answer = answers.parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
            request.verify(answer) {}
        }
        client.close()
        assertThrows<NoExporterException> { ExportedAuthConnection.fromSocket(client, schemes, platform) }
    }

    @Test
    fun `a connection that is not TLS 1_3 is refused`() = withSockets("TLSv1.2") { client, _ ->
        assertThrows<NotTls13Exception> { ExportedAuthConnection.fromSocket(client, schemes, platform) }
        assertThrows<NotTls13Exception> {
            ExportedAuthConnection.fromExporter(Role.CLIENT, schemes, 0x0303, 0x1301, FakeExporter("a"))
        }
    }

    @Test
    fun `a handshake that is not complete is refused`() {
        val engine = SSLContext.getDefault().createSSLEngine().apply { useClientMode = true }
        assertThrows<HandshakeIncompleteException> { ExportedAuthConnection.fromEngine(engine, schemes, platform) }
    }

    @Test
    fun `an exporter that fails is refused`() {
        val failure = IllegalStateException("closed")
        val error = assertThrows<NoExporterException> {
            ExportedAuthConnection.fromExporter(Role.CLIENT, schemes, 0x0304, 0x1301) { _, _, _ -> throw failure }
        }
        assertSame(failure, error.cause)
        assertThrows<NoExporterException> {
            ExportedAuthConnection.fromExporter(Role.CLIENT, schemes, 0x0304, 0x1301) { _, _, length -> ByteArray(length - 1) }
        }
    }

    @Test
    fun `every TLS 1_3 cipher suite works`() {
        for ((suite, size) in mapOf(0x1301 to 32, 0x1302 to 48, 0x1303 to 32, 0x1304 to 32, 0x1305 to 32)) {
            fun endpoint(role: Role) = ExportedAuthConnection.fromExporter(role, schemes, 0x0304, suite) { label, context, length ->
                assertEquals(size, length)
                FakeExporter("a").export(label, context, length)
            }
            val request = endpoint(Role.CLIENT).newRequest()
            val answer = endpoint(Role.SERVER).parseRequest(request.toByteArray()).authenticate(identity().chain, identity().key)
            request.verify(answer) {}
        }
        assertThrows<UnsupportedCipherSuiteException> {
            ExportedAuthConnection.fromExporter(Role.CLIENT, schemes, 0x0304, 0xc02b, FakeExporter("a"))
        }
    }

    @Test
    fun `the list of schemes is checked`() {
        assertThrows<NoSchemesException> { endpoints(*emptyArray<SignatureScheme>()) }
        assertEquals(SignatureScheme.entries.toList(), SignatureScheme.supported())

        // Without a provider that has ML-DSA. Newer JDKs have it in a provider of their own.
        val all = Security.getProviders()
        val removed = all.withIndex().filter { it.value.getService("Signature", "ML-DSA-65") != null }
        try {
            removed.forEach { Security.removeProvider(it.value.name) }
            assertFalse(SignatureScheme.ML_DSA_65.isSupported)
            assertTrue(P256.isSupported)
            assertThrows<UnsupportedSchemeException> { endpoints(P256, SignatureScheme.ML_DSA_65) }
        } finally {
            removed.forEach { Security.insertProviderAt(it.value, it.index + 1) }
        }
        assertEquals(all.map { it.name }, Security.getProviders().map { it.name })
    }

    /** The JDK has other names and parameters for RSASSA-PSS than Bouncy Castle and Android. */
    @Test
    fun `the providers of the JDK are enough for the classical schemes`() {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        val classical = SignatureScheme.entries.filterNot { it.name.startsWith("ML_DSA") }
        assertTrue(SignatureScheme.supported().containsAll(classical))
        for (scheme in classical) {
            val identity = newIdentity(newKey(scheme))
            val ends = endpoints(scheme)
            val request = ends.client.newRequest()
            val answer = ends.server.parseRequest(request.toByteArray()).authenticate(identity.chain, identity.key)
            assertEquals(scheme, request.verify(answer) {}.scheme)
        }
    }
}
