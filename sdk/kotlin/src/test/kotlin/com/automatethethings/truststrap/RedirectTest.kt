// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package com.automatethethings.truststrap

import com.automatethethings.truststrap.config.BootstrapMethod
import com.automatethethings.truststrap.config.DirectConfig
import com.automatethethings.truststrap.config.SPKIConfig
import com.automatethethings.truststrap.config.TrustStrapConfig
import com.automatethethings.truststrap.error.RedirectRefusedException
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** No fetch follows a redirect, whatever it leads to. */
class RedirectTest {

    companion object {
        @TempDir
        @JvmStatic
        lateinit var dir: File

        private lateinit var server: TestIdentity
        private lateinit var client: TestIdentity

        @BeforeAll
        @JvmStatic
        fun identities() {
            server = TestIdentity(dir, "server")
            client = TestIdentity(dir, "client")
        }
    }

    private val address = InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0)
    private val running = mutableListOf<HttpServer>()

    @AfterEach
    fun stop() = running.forEach { it.stop(0) }

    private fun start(http: HttpServer, handle: (HttpExchange) -> Unit): String {
        http.createContext("/") { exchange -> exchange.use(handle) }
        http.start()
        running.add(http)
        val scheme = if (http is HttpsServer) "https" else "http"
        return "$scheme://127.0.0.1:${http.address.port}"
    }

    /** Has the key every client below accepts, and takes a client certificate if there is one. */
    private fun https(): HttpServer = HttpsServer.create(address, 0).apply {
        httpsConfigurator = object : HttpsConfigurator(server.serverContext(client = client.certificate)) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(sslContext.defaultSSLParameters.apply { wantClientAuth = true })
            }
        }
    }

    private fun answerBundle(exchange: HttpExchange) {
        val body = server.certificatePem.toByteArray()
        exchange.sendResponseHeaders(200, body.size.toLong())
        exchange.responseBody.write(body)
    }

    private fun fetches(url: String): Map<String, () -> Any> {
        val pin = PinnedTls.spkiPin(server.certificate)
        val identity = ClientIdentity.fromPem(client.certificatePem, client.keyPem)
        fun pinned(config: SPKIConfig): () -> Any =
            { TrustStrapClient(TrustStrapConfig(spkiConfig = config)).fetchWithMethod(BootstrapMethod.SPKI) }
        return mapOf(
            "one-sided" to pinned(SPKIConfig(url, pin)),
            "two-sided" to pinned(SPKIConfig(url, pin, identity)),
            "direct" to {
                server.trustedByHttps {
                    TrustStrapClient(TrustStrapConfig(directConfig = DirectConfig(url)))
                        .fetchWithMethod(BootstrapMethod.DIRECT)
                }
            }
        )
    }

    private fun refusesRedirectsTo(destination: String?, requests: AtomicInteger) {
        for (status in listOf(301, 302, 303, 307, 308)) {
            val asked = AtomicInteger()
            val url = start(https()) { exchange ->
                if (asked.incrementAndGet() > 1) {
                    answerBundle(exchange)
                } else {
                    exchange.responseHeaders.add("Location", "${destination.orEmpty()}/moved")
                    exchange.sendResponseHeaders(status, -1)
                }
            }
            for ((name, fetch) in fetches(url)) {
                asked.set(0)
                val failure = runCatching(fetch).exceptionOrNull()
                assertEquals(0, requests.get(), "$name, $status: requests to the destination")
                assertEquals(1, asked.get(), "$name, $status: requests to the server")
                assertEquals(status, assertIs<RedirectRefusedException>(failure, "$name, $status").httpStatusCode)
            }
        }
    }

    @Test
    fun `a redirect to an HTTP server is refused and nothing is sent there`() {
        val requests = AtomicInteger()
        val destination = start(HttpServer.create(address, 0)) { requests.incrementAndGet(); answerBundle(it) }
        refusesRedirectsTo(destination, requests)
    }

    @Test
    fun `a redirect to another HTTPS server is refused and nothing is sent there`() {
        val requests = AtomicInteger()
        val destination = start(https()) { requests.incrementAndGet(); answerBundle(it) }
        // The destination serves every one of these clients, so only the refusal keeps them away.
        for ((name, fetch) in fetches(destination)) {
            fetch()
            assertEquals(1, requests.getAndSet(0), name)
        }
        refusesRedirectsTo(destination, requests)
    }

    @Test
    fun `a redirect within the server is refused`() = refusesRedirectsTo(null, AtomicInteger())
}
