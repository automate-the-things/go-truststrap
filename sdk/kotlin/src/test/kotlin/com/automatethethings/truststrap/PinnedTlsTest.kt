/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.config.BootstrapMethod
import com.automatethethings.truststrap.config.DirectConfig
import com.automatethethings.truststrap.config.SPKIConfig
import com.automatethethings.truststrap.config.TrustStrapConfig
import com.automatethethings.truststrap.error.ConfigException
import com.automatethethings.truststrap.error.DirectException
import com.automatethethings.truststrap.error.SPKIException
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.CacheRequest
import java.net.CacheResponse
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ResponseCache
import java.net.SecureCacheResponse
import java.net.URI
import java.net.URLConnection
import java.security.Principal
import java.security.cert.Certificate
import java.util.concurrent.atomic.AtomicInteger
import javax.security.auth.x500.X500Principal
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PinnedTlsTest {

    companion object {
        @TempDir
        @JvmStatic
        lateinit var dir: File

        private lateinit var server: TestIdentity

        @BeforeAll
        @JvmStatic
        fun identities() {
            server = TestIdentity(dir, "server")
        }
    }

    private val loopback: InetAddress = InetAddress.getByName("127.0.0.1")

    private fun <T> withHttps(protocol: String, status: Int, body: ByteArray, run: (TrustStrapClient) -> T): T =
        withHttpsUrl(protocol, status, body) { url ->
            run(TrustStrapClient(TrustStrapConfig(spkiConfig = SPKIConfig(url, PinnedTls.spkiPin(server.certificate)))))
        }

    /** [missing] is how many bytes the server announces and does not send. */
    private fun <T> withHttpsUrl(
        protocol: String,
        status: Int,
        body: ByteArray,
        missing: Int = 0,
        run: (String) -> T
    ): T {
        val https = HttpsServer.create(InetSocketAddress(loopback, 0), 0)
        https.httpsConfigurator = object : HttpsConfigurator(server.serverContext()) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(sslContext.defaultSSLParameters.apply { protocols = arrayOf(protocol) })
            }
        }
        https.createContext("/v1/ca/bootstrap") { exchange ->
            exchange.use {
                it.sendResponseHeaders(status, body.size.toLong() + missing)
                it.responseBody.write(body)
            }
        }
        https.start()
        try {
            return run("https://127.0.0.1:${https.address.port}")
        } finally {
            https.stop(0)
        }
    }

    @Test
    fun `a TLS 1_2 server is refused`() {
        val body = server.certificatePem.toByteArray()
        withHttps("TLSv1.2", 200, body) {
            val e = assertThrows<DirectException> { it.fetchWithMethod(BootstrapMethod.SPKI) }
            assertNotNull(e.cause)
        }
        // The same server with TLS 1.3 is accepted, so the version was the reason.
        withHttps("TLSv1.3", 200, body) {
            assertEquals(1, it.fetchWithMethod(BootstrapMethod.SPKI).certificateCount)
        }
    }

    @Test
    fun `a system property cannot turn TLS 1_2 on`() {
        System.setProperty("https.protocols", "TLSv1.2,TLSv1.3")
        try {
            withHttps("TLSv1.2", 200, server.certificatePem.toByteArray()) {
                assertThrows<ConfigException> { it.fetchWithMethod(BootstrapMethod.SPKI) }
            }
        } finally {
            System.clearProperty("https.protocols")
        }
    }

    @Test
    fun `a response over the limit is an error and the server's words reach the caller`() {
        withHttps("TLSv1.3", 200, ByteArray(1024 * 1024 + 1)) {
            val e = assertThrows<DirectException> { it.fetchWithMethod(BootstrapMethod.SPKI) }
            assertTrue(e.reason.contains("over"), e.reason)
        }
        withHttps("TLSv1.3", 500, "the bundle is over the limit".toByteArray()) {
            val e = assertThrows<DirectException> { it.fetchWithMethod(BootstrapMethod.SPKI) }
            assertEquals(500, e.httpStatusCode)
            assertEquals("the bundle is over the limit", e.reason)
        }
    }

    @Test
    fun `a response that ends early is an error`() {
        withHttpsUrl("TLSv1.3", 200, server.certificatePem.toByteArray(), missing = 100) { url ->
            val config = SPKIConfig(url, PinnedTls.spkiPin(server.certificate))
            val client = TrustStrapClient(TrustStrapConfig(spkiConfig = config))
            assertThrows<DirectException> { client.fetchWithMethod(BootstrapMethod.SPKI) }
        }
    }

    /** Answers every request with [stored], as if an earlier fetch had stored it, and counts its calls. */
    private class StoredResponse(private val stored: ByteArray, private val chain: List<Certificate>) : ResponseCache() {
        val calls = AtomicInteger()

        override fun get(uri: URI, method: String, headers: Map<String, List<String>>): CacheResponse {
            calls.incrementAndGet()
            return object : SecureCacheResponse() {
                override fun getHeaders(): Map<String?, List<String>> = mapOf(null to listOf("HTTP/1.1 200 OK"))
                override fun getBody(): InputStream = ByteArrayInputStream(stored)
                override fun getCipherSuite() = "TLS_AES_128_GCM_SHA256"
                override fun getLocalCertificateChain() = chain
                override fun getServerCertificateChain() = chain
                override fun getPeerPrincipal(): Principal = X500Principal("CN=stored")
                override fun getLocalPrincipal(): Principal = X500Principal("CN=stored")
            }
        }

        override fun put(uri: URI, connection: URLConnection): CacheRequest? {
            calls.incrementAndGet()
            return null
        }
    }

    @Test
    fun `a cached response never stands in for the handshake`() {
        val body = server.certificatePem.toByteArray()
        val cache = StoredResponse(body, listOf(server.certificate))
        val before = ResponseCache.getDefault()
        ResponseCache.setDefault(cache)
        try {
            withHttpsUrl("TLSv1.3", 200, body) { url ->
                val otherPin = "00".repeat(32)
                val identity = ClientIdentity.fromPem(server.certificatePem, server.keyPem)
                for (config in listOf(SPKIConfig(url, otherPin), SPKIConfig(url, otherPin, identity))) {
                    val client = TrustStrapClient(TrustStrapConfig(spkiConfig = config))
                    assertThrows<SPKIException> { client.fetchWithMethod(BootstrapMethod.SPKI) }
                }
                // The system trust store does not know this server.
                val direct = TrustStrapClient(TrustStrapConfig(directConfig = DirectConfig(url)))
                assertThrows<DirectException> { direct.fetchWithMethod(BootstrapMethod.DIRECT) }

                val pinned = SPKIConfig(url, PinnedTls.spkiPin(server.certificate))
                TrustStrapClient(TrustStrapConfig(spkiConfig = pinned)).fetchWithMethod(BootstrapMethod.SPKI)
            }
        } finally {
            ResponseCache.setDefault(before)
        }
        assertEquals(0, cache.calls.get(), "no fetch reads or fills the cache")
    }

    @Test
    fun `a malformed pin is refused`() {
        for (pin in listOf("", "aabb", "zz".repeat(32), "aa".repeat(33))) {
            assertThrows<ConfigException> { PinnedTls.socketFactory(pin) }
        }
    }

    @Test
    fun `a client identity is read whole or not at all`() {
        val cert = server.certificatePem
        val key = server.keyPem
        val both = ClientIdentity.fromPem("# mine\r\n${cert.replace("\n", "\r\n")}\n$cert", "# mine\n$key# end")
        assertEquals(2, both.certificateChain.size)
        ClientIdentity.fromPem(cert.trimEnd(), key + cert)

        val cut = cert.take(cert.length / 2)
        val beginLine = cert.lineSequence().first()
        for (broken in listOf(
            cert + cut,
            cert + cert.dropLast(3),
            "$cert-----BEG",
            "$cert$beginLine\n",
            cert + cert.removePrefix(beginLine),
            cut + "\n" + cert,
            cert.trimEnd() + cert,
            cert.replace("END CERTIFICATE", "END X509 CRL"),
            cert.replaceFirst("\nMII", "\n!MII"),
            TestIdentity.pem("CERTIFICATE", server.certificate.encoded + ByteArray(1))
        )) {
            assertThrows<ConfigException>(broken) { ClientIdentity.fromPem(broken, key) }
        }
        for (broken in listOf(key + key, key + cut, key.dropLast(3), key.replaceFirst("\nM", "\n!M"))) {
            assertThrows<ConfigException> { ClientIdentity.fromPem(cert, broken) }
        }
    }

    @Test
    fun `a client identity is read from PEM and never prints its key`() {
        val identity = ClientIdentity.fromPem(server.certificatePem, server.keyPem)
        assertEquals(PinnedTls.spkiPin(server.certificate), identity.spkiPin)
        assertEquals("ClientIdentity(spkiPin=${identity.spkiPin})", identity.toString())

        assertThrows<ConfigException> { ClientIdentity.fromPem("", server.keyPem) }
        assertThrows<ConfigException> { ClientIdentity.fromPem(server.certificatePem, server.certificatePem) }
        assertThrows<ConfigException> {
            ClientIdentity.fromPem(server.certificatePem, TestIdentity.pem("PRIVATE KEY", ByteArray(3)))
        }
        assertThrows<ConfigException> { ClientIdentity(emptyList(), server.key) }
    }
}
