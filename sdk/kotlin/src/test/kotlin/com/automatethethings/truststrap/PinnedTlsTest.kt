/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.config.BootstrapMethod
import com.automatethethings.truststrap.config.SPKIConfig
import com.automatethethings.truststrap.config.TrustStrapConfig
import com.automatethethings.truststrap.error.ConfigException
import com.automatethethings.truststrap.error.DirectException
import com.automatethethings.truststrap.error.ExporterUnavailableException
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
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

    private fun <T> withHttps(protocol: String, status: Int, body: ByteArray, run: (TrustStrapClient) -> T): T {
        val https = HttpsServer.create(InetSocketAddress(loopback, 0), 0)
        https.httpsConfigurator = object : HttpsConfigurator(server.serverContext()) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(sslContext.defaultSSLParameters.apply { protocols = arrayOf(protocol) })
            }
        }
        https.createContext("/v1/ca/bootstrap") { exchange ->
            exchange.use {
                it.sendResponseHeaders(status, body.size.toLong())
                it.responseBody.write(body)
            }
        }
        https.start()
        try {
            val url = "https://127.0.0.1:${https.address.port}"
            return run(TrustStrapClient(TrustStrapConfig(spkiConfig = SPKIConfig(url, PinnedTls.spkiPin(server.certificate)))))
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
    fun `a malformed pin is refused`() {
        for (pin in listOf("", "aabb", "zz".repeat(32), "aa".repeat(33))) {
            assertThrows<ConfigException> { PinnedTls.socketFactory(pin) }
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

    /** Opens one pinned session and gives both of its ends to [run]. */
    private fun <T> session(run: (SSLSocket, SSLSocket) -> T): T {
        val listener = server.serverContext().serverSocketFactory.createServerSocket(0, 1, loopback) as SSLServerSocket
        listener.use {
            val accepted = CompletableFuture.supplyAsync {
                (listener.accept() as SSLSocket).apply { startHandshake() }
            }
            val factory = PinnedTls.socketFactory(PinnedTls.spkiPin(server.certificate))
            (factory.createSocket(loopback, listener.localPort) as SSLSocket).use { near ->
                near.startHandshake()
                assertEquals("TLSv1.3", near.session.protocol)
                return accepted.get(20, TimeUnit.SECONDS).use { far -> run(near, far) }
            }
        }
    }

    @Test
    fun `the exporter is equal on both ends and differs between sessions`() {
        if (Runtime.version().feature() < 25) {
            session { near, _ -> assertThrows<ExporterUnavailableException> { TlsExporter.channelBinding(near) } }
            return
        }
        val values = List(2) {
            session { near, far ->
                val value = TlsExporter.channelBinding(near)
                assertEquals(TlsExporter.SIZE, value.size)
                assertContentEquals(value, TlsExporter.channelBinding(far))
                value
            }
        }
        assertFalse(values[0].contentEquals(values[1]))
    }
}
