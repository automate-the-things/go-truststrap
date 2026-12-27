// SPDX-License-Identifier: Apache-2.0
package com.automatethethings.truststrap

import com.automatethethings.truststrap.error.ExporterUnavailableException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URI
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * Compares the exporter with the Go library's on the other end of the same
 * connection. The Go end is `internal/cmd/exporter-peer`, which sends the value
 * it computed.
 *
 * The tags select the runtime in build.gradle.kts. No test here looks at the
 * Java version, so none can pass on a runtime it is not meant for.
 */
class TlsExporterTest {

    @TempDir
    lateinit var dir: File

    private lateinit var peer: Process
    private lateinit var address: URI
    private lateinit var serverPin: String
    private lateinit var identity: ClientIdentity

    @BeforeEach
    fun start() {
        val server = TestIdentity(dir, "server")
        val client = TestIdentity(dir, "client")
        serverPin = PinnedTls.spkiPin(server.certificate)
        identity = ClientIdentity.fromPem(client.certificatePem, client.keyPem)

        val certificate = File(dir, "server.crt").apply { writeText(server.certificatePem) }
        val key = File(dir, "server.key").apply { writeText(server.keyPem) }
        peer = ProcessBuilder(
            System.getProperty("truststrap.exporterPeer"),
            "-cert-file", certificate.path, "-key-file", key.path, "-client-pin", identity.spkiPin
        ).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        val line = CompletableFuture.supplyAsync { peer.inputStream.bufferedReader().readLine() }
        address = URI("tls://${line.get(20, TimeUnit.SECONDS)}")
    }

    @AfterEach
    fun stop() {
        peer.outputStream.close()
        if (!peer.waitFor(10, TimeUnit.SECONDS)) peer.destroyForcibly()
    }

    private fun <T> connected(run: (SSLSocket) -> T): T =
        PinnedTls.connect(address.host, address.port, serverPin, identity).use(run)

    private fun hex(value: ByteArray) = value.joinToString("") { "%02x".format(it) }

    @Test
    @Tag("exporter")
    fun `Go and Kotlin export the same value and it differs between sessions`() {
        val values = List(2) {
            connected { socket ->
                val own = TlsExporter.channelBinding(socket)
                assertEquals(TlsExporter.SIZE, own.size)
                assertEquals(hex(socket.inputStream.readBytes()), hex(own))
                own
            }
        }
        assertFalse(values[0].contentEquals(values[1]))
    }

    @Test
    @Tag("no-exporter")
    fun `a platform without an exporter gives a typed error`() {
        connected { socket ->
            assertThrows<ExporterUnavailableException> { TlsExporter.channelBinding(socket) }
            assertEquals(TlsExporter.SIZE, socket.inputStream.readBytes().size)
        }
    }
}
