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
import com.automatethethings.truststrap.error.PinFormatException
import com.automatethethings.truststrap.error.PinHashNotAllowedException
import com.automatethethings.truststrap.error.UnknownPinHashException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SpkiPinTest {

    private class Vector(val key: String, val hash: PinHash, val digest: String, val certificate: X509Certificate) {
        val stated = "${hash.canonicalName}:$digest"
    }

    /** The pins that the Go tests compute too. */
    private val vectors: List<Vector> = File(System.getProperty("truststrap.spkiPinVectors")).readLines()
        .filterNot { it.startsWith("#") }
        .map { line ->
            val (key, hash, digest, der) = line.split(" ")
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(Base64.getDecoder().decode(der).inputStream()) as X509Certificate
            Vector(key, PinHash.parse(hash), digest, certificate)
        }

    private fun vector(hash: PinHash) = vectors.first { it.hash == hash }

    @Test
    fun `the shared vectors give the same pins as in Go`() {
        assertEquals(PinHash.entries.toSet(), vectors.map { it.hash }.toSet())
        for (v in vectors) {
            val want = if (v.hash == PinHash.SHA_256) v.digest else v.stated
            assertEquals(want, PinnedTls.spkiPin(v.certificate, v.hash), "${v.key} ${v.hash}")
            assertTrue(SpkiPin.parse(v.stated).matches(v.certificate), "${v.key} ${v.hash}")
        }
    }

    @Test
    fun `a pin of another key does not match under any hash`() {
        for (v in vectors) {
            for (other in vectors.filter { it.hash == v.hash && it.key != v.key }) {
                assertFalse(SpkiPin.parse(v.stated).matches(other.certificate), "${v.key} ${other.key} ${v.hash}")
            }
        }
    }

    @Test
    fun `a pin that states no hash is SHA-256`() {
        val v = vector(PinHash.SHA_256)
        assertEquals(PinHash.SHA_256, PinHash.DEFAULT)
        for (text in listOf(v.digest, v.digest.uppercase(), " ${v.digest}\n", v.stated)) {
            val pin = SpkiPin.parse(text)
            assertEquals(PinHash.SHA_256, pin.hash)
            assertEquals(v.digest, pin.toString())
            assertTrue(pin.matches(v.certificate))
        }
        assertEquals(v.digest, PinnedTls.spkiPin(v.certificate))
    }

    @Test
    fun `an unknown hash is refused by name`() {
        for (name in listOf("", "sha-384", "SHA384", "SHA-1", "SHA3-256")) {
            assertEquals(name, assertThrows<UnknownPinHashException> { PinHash.parse(name) }.hash)
            val e = assertThrows<UnknownPinHashException> { PinnedTls.socketFactory("$name:not a digest") }
            assertEquals(name, e.hash)
        }
    }

    @Test
    fun `a hash outside the list is refused before the digest is read`() {
        val allowed = setOf(PinHash.SHA_256, PinHash.SHA_384)
        val e = assertThrows<PinHashNotAllowedException> {
            PinnedTls.socketFactory("SHA-512:not a digest", allowedHashes = allowed)
        }
        assertEquals(PinHash.SHA_512, e.hash)
        assertEquals(allowed, e.allowed)
        assertTrue(e.reason.contains("SHA-512"), e.reason)

        // A pin that states no hash is held to the list too.
        assertThrows<PinHashNotAllowedException> {
            SpkiPin.parse(vector(PinHash.SHA_256).digest, setOf(PinHash.SHA_384))
        }
        SpkiPin.parse(vector(PinHash.SHA_384).stated, allowed)
    }

    @Test
    fun `a digest of the wrong form is refused`() {
        for (hash in PinHash.entries) {
            val digits = hash.digestBytes * 2
            for (digest in listOf("", "a".repeat(digits - 1), "a".repeat(digits + 2), "g".repeat(digits), "٣".repeat(digits))) {
                val e = assertThrows<PinFormatException> { SpkiPin.parse("$hash:$digest") }
                assertEquals(hash, e.hash)
            }
        }
        assertThrows<PinFormatException> { SpkiPin.parse(vector(PinHash.SHA_384).digest) }
    }

    @Test
    fun `pins are equal when hash and digest are`() {
        val v = vector(PinHash.SHA_384)
        assertEquals(SpkiPin.of(v.certificate, v.hash), SpkiPin.parse(v.stated.replace(v.digest, v.digest.uppercase())))
        assertEquals(SpkiPin.of(v.certificate, v.hash).hashCode(), SpkiPin.parse(v.stated).hashCode())
        assertNotEquals(SpkiPin.of(v.certificate), SpkiPin.of(v.certificate, v.hash))
    }

    @Test
    fun `the configuration takes one pin`() {
        val v = vector(PinHash.SHA_384)
        val sha256 = vector(PinHash.SHA_256).digest
        fun fetch(config: SPKIConfig) =
            TrustStrapClient(TrustStrapConfig(spkiConfig = config)).fetchWithMethod(BootstrapMethod.SPKI)

        val url = "https://127.0.0.1:1"
        assertThrows<ConfigException> { fetch(SPKIConfig(url, sha256, spkiPin = v.stated)) }
        assertThrows<PinHashNotAllowedException> { fetch(SPKIConfig(url, v.stated)) }
        assertThrows<PinHashNotAllowedException> { fetch(SPKIConfig(url, sha256, allowedHashes = setOf(PinHash.SHA_384))) }
        assertThrows<PinHashNotAllowedException> {
            fetch(SPKIConfig(url, spkiPin = v.stated, allowedHashes = setOf(PinHash.SHA_512)))
        }

        assertTrue(TrustStrapConfig(spkiEnabled = true, spkiConfig = SPKIConfig(url, spkiPin = v.stated)).hasConfiguredMethod())
        assertFalse(TrustStrapConfig(spkiEnabled = true, spkiConfig = SPKIConfig(url)).hasConfiguredMethod())
    }
}
