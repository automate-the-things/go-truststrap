/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import java.io.File
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** A self-signed key pair for tests, made with the JDK's keytool. */
internal class TestIdentity(dir: File, name: String) {

    private val password = "changeit"
    private val store: KeyStore

    init {
        val file = File(dir, "$name.p12")
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val process = ProcessBuilder(
            keytool, "-genkeypair", "-alias", "key", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=$name", "-ext", "san=ip:127.0.0.1,dns:localhost", "-ext", "bc:c=ca:true",
            "-validity", "30", "-storetype", "PKCS12", "-keystore", file.path, "-storepass", password
        ).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        assertTrue(process.waitFor(30, TimeUnit.SECONDS), "keytool did not finish")
        assertEquals(0, process.exitValue(), output)
        store = KeyStore.getInstance("PKCS12").apply {
            file.inputStream().use { load(it, password.toCharArray()) }
        }
    }

    val certificate = store.getCertificate("key") as X509Certificate
    val key = store.getKey("key", password.toCharArray()) as PrivateKey
    val certificatePem = pem("CERTIFICATE", certificate.encoded)
    val keyPem = pem("PRIVATE KEY", key.encoded)

    /**
     * A server context that presents this identity, with [extra] after it, and
     * accepts [client] when it asks for a client certificate.
     */
    fun serverContext(vararg extra: X509Certificate, client: X509Certificate? = null): SSLContext {
        val chained = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("key", key, password.toCharArray(), arrayOf(certificate, *extra))
        }
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keys.init(chained, password.toCharArray())
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, client?.let { trusting(it) }, null) }
    }

    /** Runs [run] while HTTPS connections trust this identity, as if it were in the system trust store. */
    fun <T> trustedByHttps(run: () -> T): T {
        val context = SSLContext.getInstance("TLS").apply { init(null, trusting(certificate), null) }
        val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
        HttpsURLConnection.setDefaultSSLSocketFactory(context.socketFactory)
        try {
            return run()
        } finally {
            HttpsURLConnection.setDefaultSSLSocketFactory(previous)
        }
    }

    private fun trusting(anchor: X509Certificate): Array<TrustManager> {
        val anchors = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("anchor", anchor)
        }
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(anchors) }.trustManagers
    }

    companion object {
        /** Writes [der] as one PEM block. */
        fun pem(label: String, der: ByteArray): String =
            "-----BEGIN $label-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) +
                "\n-----END $label-----\n"
    }
}
