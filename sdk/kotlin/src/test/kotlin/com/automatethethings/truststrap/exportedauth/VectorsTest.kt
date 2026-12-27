package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.PeerDeclinedException
import org.json.JSONObject
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** The vectors that the Go package made: Go and Kotlin make and accept the same bytes, in both roles. */
class VectorsTest {
    private class Vector(private val json: JSONObject) {
        val name: String = json.getString("name")
        val role = if (json.getString("authenticator_role") == "client") Role.CLIENT else Role.SERVER
        val serverName: String? = json.getString("request_server_name").ifEmpty { null }
        val requestSchemes = json.getJSONArray("request_signature_schemes").map { it as Int }
        val chain = json.getJSONArray("certificate_chain").map { hex(it as String) }
        val scheme = SignatureScheme.of(json.getInt("signature_scheme"))!!

        fun bytes(field: String) = hex(json.getString(field))

        fun endpoint(role: Role) = ExportedAuthConnection.fromExporter(
            role, requestSchemes.map { SignatureScheme.of(it)!! }, 0x0304, json.getInt("cipher_suite"),
        ) { label, _, _ ->
            when (label) {
                "EXPORTER-client authenticator handshake context" -> bytes("exporter_client_handshake_context")
                "EXPORTER-client authenticator finished key" -> bytes("exporter_client_finished_key")
                "EXPORTER-server authenticator handshake context" -> bytes("exporter_server_handshake_context")
                "EXPORTER-server authenticator finished key" -> bytes("exporter_server_finished_key")
                else -> error(label)
            }
        }

        fun request() = endpoint(role.peer).newRequest(bytes("request_context"), serverName)

        fun peerRequest() = endpoint(role).parseRequest(bytes("expected_request"))

        fun privateKey() = KeyFactory.getInstance(
            when {
                scheme.name.startsWith("ML_DSA") -> scheme.name.replace('_', '-')
                scheme.name.startsWith("ECDSA") -> "EC"
                scheme.name.startsWith("RSA") -> "RSA"
                else -> "Ed25519"
            },
        ).generatePrivate(PKCS8EncodedKeySpec(bytes("private_key_pkcs8")))

        private fun hex(text: String) = ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    private val vectors = JSONObject(File(System.getProperty("exportedauth.vectors")).readText())
        .getJSONArray("vectors").map { Vector(it as JSONObject) }

    @BeforeEach
    fun providers() = installBouncyCastle()

    @Test
    fun `vectors cover every scheme and both roles`() {
        assertEquals(SignatureScheme.entries.toSet(), vectors.map { it.scheme }.toSet())
        assertEquals(Role.entries.toSet(), vectors.map { it.role }.toSet())
    }

    @TestFactory
    fun `makes the messages of Go`() = vectors.map { v ->
        DynamicTest.dynamicTest(v.name) {
            assertContentEquals(v.bytes("expected_request"), v.request().toByteArray())
            val peerRequest = v.peerRequest()
            assertEquals(v.serverName, peerRequest.serverName)
            assertEquals(v.requestSchemes, peerRequest.schemes)
            assertContentEquals(v.bytes("request_context"), peerRequest.context)
            // Most schemes are randomized, so the recorded signature stands for a new one.
            val made = peerRequest.authenticate(v.chain) { scheme, content ->
                assertEquals(v.scheme, scheme)
                assertContentEquals(v.bytes("expected_signed_content"), content)
                v.bytes("signature")
            }
            assertContentEquals(v.bytes("expected_authenticator"), made)
            assertContentEquals(v.bytes("expected_empty_authenticator"), v.peerRequest().decline())
        }
    }

    @TestFactory
    fun `accepts the messages of Go`() = vectors.map { v ->
        DynamicTest.dynamicTest(v.name) {
            val identity = v.request().verify(v.bytes("expected_authenticator")) {}
            assertEquals(v.scheme, identity.scheme)
            assertContentEquals(v.chain[0], identity.chain[0].encoded)
            assertThrows<PeerDeclinedException> { v.request().verify(v.bytes("expected_empty_authenticator")) {} }
        }
    }

    @TestFactory
    fun `signs with the keys of Go`() = vectors.map { v ->
        DynamicTest.dynamicTest(v.name) {
            val made = v.peerRequest().authenticate(parseChain(v.chain), v.privateKey())
            assertEquals(v.scheme, v.request().verify(made) {}.scheme)
        }
    }
}
