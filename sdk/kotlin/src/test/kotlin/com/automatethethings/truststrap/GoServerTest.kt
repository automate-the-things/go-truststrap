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
import com.automatethethings.truststrap.error.ClientCertificateNotRequestedException
import com.automatethethings.truststrap.error.DirectException
import com.automatethethings.truststrap.error.SPKIException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URI
import java.security.KeyStore
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Fetches from a real `truststrap serve`, the server written in Go. */
class GoServerTest {

    companion object {
        @TempDir
        @JvmStatic
        lateinit var dir: File

        private lateinit var server: TestIdentity
        private lateinit var client: TestIdentity
        private lateinit var other: TestIdentity

        @BeforeAll
        @JvmStatic
        fun identities() {
            server = TestIdentity(dir, "server")
            client = TestIdentity(dir, "client")
            other = TestIdentity(dir, "other")
            File(dir, "bundle.pem").writeText(other.certificatePem)
        }
    }

    private class Running(val process: Process, val url: String, val pin: String)

    private val started = mutableListOf<Process>()

    @AfterEach
    fun stop() {
        for (process in started) {
            process.destroy()
            if (!process.waitFor(10, TimeUnit.SECONDS)) process.destroyForcibly()
        }
    }

    private fun serve(certificate: File, key: File, vararg extra: String): Running {
        val process = ProcessBuilder(
            System.getProperty("truststrap.bin"), "serve",
            "--bundle-file", File(dir, "bundle.pem").path,
            "--cert-file", certificate.path, "--key-file", key.path,
            "--listen", "127.0.0.1:0", *extra
        ).directory(dir).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
        started.add(process)

        val listening = CompletableFuture<String>()
        thread(isDaemon = true) {
            val seen = StringBuilder()
            process.errorStream.bufferedReader().forEachLine {
                seen.appendLine(it)
                if (it.contains("msg=listening")) listening.complete(it)
            }
            listening.completeExceptionally(AssertionError("serve stopped: $seen"))
        }
        val line = listening.get(20, TimeUnit.SECONDS)
        fun field(name: String) = line.substringAfter(" $name=").substringBefore(" ")
        return Running(process, "https://${field("addr")}", field("spki_pin"))
    }

    private fun serveIdentity(identity: TestIdentity, vararg extra: String, chain: String = ""): Running {
        val certificate = File.createTempFile("tls", ".crt", dir).apply { writeText(identity.certificatePem + chain) }
        val key = File.createTempFile("tls", ".key", dir).apply {
            setReadable(false, false)
            setReadable(true, true)
            writeText(identity.keyPem)
        }
        return serve(certificate, key, *extra)
    }

    private fun fetchPinned(url: String, pin: String, identity: ClientIdentity? = null) =
        TrustStrapClient(TrustStrapConfig(spkiConfig = SPKIConfig(url, pin, identity)))
            .fetchWithMethod(BootstrapMethod.SPKI)

    private fun identityOf(identity: TestIdentity) = ClientIdentity.fromPem(identity.certificatePem, identity.keyPem)

    @Test
    fun `one-sided pin fetches from a server that made its own identity`() {
        val running = serve(File(dir, "new.crt"), File(dir, "new.key"))
        val result = fetchPinned(running.url, running.pin.uppercase())
        assertEquals(1, result.certificateCount)
        assertContentEquals(other.certificate.encoded, result.certificates[0])
    }

    @Test
    fun `Go and Kotlin compute the same pin`() {
        assertEquals(PinnedTls.spkiPin(server.certificate), serveIdentity(server).pin)
    }

    @Test
    fun `a server with another key is refused with a typed error`() {
        val running = serveIdentity(server)
        val wrong = PinnedTls.spkiPin(other.certificate)
        val e = assertThrows<SPKIException> { fetchPinned(running.url, wrong) }
        assertEquals(wrong, e.expectedPin)
        assertEquals(running.pin, e.actualPin)
    }

    @Test
    fun `a pin of another certificate in the chain does not verify`() {
        val running = serveIdentity(server, chain = other.certificatePem)
        val pin = PinnedTls.spkiPin(other.certificate)
        assertThrows<SPKIException> { fetchPinned(running.url, pin) }
        assertThrows<SPKIException> { fetchPinned(running.url, pin, identityOf(client)) }
    }

    @Test
    fun `two-sided pin serves the pinned client only`() {
        val pinned = identityOf(client)
        val running = serveIdentity(server, "--client-pin", pinned.spkiPin)

        assertEquals(1, fetchPinned(running.url, running.pin, pinned).certificateCount)
        assertThrows<DirectException> { fetchPinned(running.url, running.pin, identityOf(other)) }
        assertThrows<DirectException> { fetchPinned(running.url, running.pin) }
        assertThrows<SPKIException> { fetchPinned(running.url, pinned.spkiPin, pinned) }
    }

    @Test
    fun `a two-sided client refuses a server that does not ask for its certificate`() {
        val running = serveIdentity(server)
        val pinned = identityOf(client)
        assertThrows<ClientCertificateNotRequestedException> { fetchPinned(running.url, running.pin, pinned) }

        val address = URI(running.url)
        assertThrows<ClientCertificateNotRequestedException> {
            PinnedTls.connect(address.host, address.port, running.pin, pinned)
        }
        // The same server is right for a client without an identity.
        assertEquals(1, fetchPinned(running.url, running.pin).certificateCount)
    }

    @Test
    fun `connect opens a two-sided session`() {
        val pinned = identityOf(client)
        val running = serveIdentity(server, "--client-pin", pinned.spkiPin)
        val address = URI(running.url)

        PinnedTls.connect(address.host, address.port, running.pin, pinned).use { socket ->
            socket.outputStream.write("GET /v1/ca/bootstrap HTTP/1.0\r\nHost: server\r\n\r\n".toByteArray())
            val answer = socket.inputStream.readBytes().toString(Charsets.UTF_8)
            assertTrue(answer.contains(" 200 "), answer)
        }
        val e = assertThrows<SSLException> {
            PinnedTls.connect(address.host, address.port, pinned.spkiPin, pinned)
        }
        assertTrue(generateSequence<Throwable>(e) { it.cause }.any { it is SPKIException })
    }

    @Test
    fun `direct fetches from a server the trust store vouches for and from no other`() {
        val running = serveIdentity(server)
        val direct = TrustStrapClient(TrustStrapConfig(directConfig = DirectConfig(running.url)))
        assertThrows<DirectException> { direct.fetchWithMethod(BootstrapMethod.DIRECT) }

        val store = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("server", server.certificate)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val context = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
        val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
        HttpsURLConnection.setDefaultSSLSocketFactory(context.socketFactory)
        try {
            assertEquals(1, direct.fetchWithMethod(BootstrapMethod.DIRECT).certificateCount)
        } finally {
            HttpsURLConnection.setDefaultSSLSocketFactory(previous)
        }
    }
}
