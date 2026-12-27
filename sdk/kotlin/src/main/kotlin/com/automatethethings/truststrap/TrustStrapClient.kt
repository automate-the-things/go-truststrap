/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.config.BootstrapMethod
import com.automatethethings.truststrap.config.TrustStrapConfig
import com.automatethethings.truststrap.error.*
import com.automatethethings.truststrap.result.CABundleResult
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.URL
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.logging.Level
import java.util.logging.Logger
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * Client for fetching CA certificate bundles using secure bootstrap mechanisms.
 *
 * Implements multiple trust-establishment methods in priority order:
 *
 * 1. **DANE**: DNS-based Authentication of Named Entities using TLSA records
 *    (it refuses until this SDK has a DNSSEC-validating resolver)
 * 2. **SPKI**: TLS 1.3 with the server verified by the pin of its public key,
 *    and with a client identity the server checks the client's pin too
 * 3. **Direct**: HTTPS over TLS 1.3 with the system trust store
 *
 * This is a pure-JVM client with no Android dependencies.
 *
 * Example usage:
 * ```kotlin
 * val config = TrustStrapConfig(
 *     spkiEnabled = true,
 *     spkiConfig = SPKIConfig(
 *         serverUrl = "https://kms.example.com:8443",
 *         spkiPinSha256 = "0102030405..." // 64 hex digits, as `truststrap serve` logs it
 *     )
 * )
 * val client = TrustStrapClient(config)
 * val result = client.fetchCABundle()
 * println("Fetched ${result.certificates.size} certificates via ${result.method}")
 * ```
 *
 * @property config The bootstrap configuration.
 */
class TrustStrapClient(private val config: TrustStrapConfig) {

    companion object {
        private val logger = Logger.getLogger(TrustStrapClient::class.java.name)
        private const val BOOTSTRAP_PATH = "/v1/ca/bootstrap"
        private const val MAX_RESPONSE_SIZE = 1 * 1024 * 1024 // 1 MB
        private const val MAX_ERROR_SIZE = 4096
        private const val MAX_CAUSES = 16
        private val REDIRECTS = setOf(301, 302, 303, 307, 308)
        private const val PEM_CERT_BEGIN = "-----BEGIN CERTIFICATE-----"
        private const val PEM_CERT_END = "-----END CERTIFICATE-----"
    }

    /**
     * Fetch CA bundle using auto-bootstrap mechanism.
     *
     * Tries each enabled bootstrap method in priority order and returns the
     * first successful result. If all methods fail, throws
     * [BootstrapFailedException] containing errors from all attempts.
     *
     * @return The CA bundle result from the first successful method.
     * @throws NoMethodsConfiguredException If no methods are enabled.
     * @throws BootstrapFailedException If all methods fail.
     */
    fun fetchCABundle(): CABundleResult {
        val enabledMethods = config.getEnabledMethods()
        if (enabledMethods.isEmpty()) {
            throw NoMethodsConfiguredException()
        }

        val attempts = mutableListOf<MethodAttemptError>()

        for (method in enabledMethods) {
            try {
                logger.info("Attempting bootstrap method: $method")
                val result = fetchWithMethod(method)
                logger.info("Bootstrap succeeded with method: $method")
                return result
            } catch (e: Exception) {
                logger.log(Level.WARNING, "Bootstrap method $method failed: ${e.message}")
                attempts.add(MethodAttemptError(method, e))
            }
        }

        throw BootstrapFailedException(attempts)
    }

    /**
     * Fetch CA bundle using a specific bootstrap method.
     *
     * @param method The bootstrap method to use.
     * @return The CA bundle result.
     */
    fun fetchWithMethod(method: BootstrapMethod): CABundleResult {
        return when (method) {
            BootstrapMethod.DANE -> fetchWithDANE()
            BootstrapMethod.SPKI -> fetchWithSPKI()
            BootstrapMethod.DIRECT -> fetchWithDirect()
        }
    }

    // -------------------------------------------------------------------------
    // DANE
    // -------------------------------------------------------------------------

    private fun fetchWithDANE(): CABundleResult {
        val daneConfig = config.daneConfig
        if (daneConfig.serverUrl.isBlank()) {
            throw DANEException("DANE server URL not configured")
        }

        throw DANEException("this SDK has no DNSSEC-validating resolver yet, so it cannot verify the server")
    }

    // -------------------------------------------------------------------------
    // SPKI Pinning
    // -------------------------------------------------------------------------

    private fun fetchWithSPKI(): CABundleResult {
        val spkiConfig = config.spkiConfig
        if (spkiConfig.serverUrl.isBlank()) {
            throw SPKIException("", "SPKI server URL not configured")
        }
        if (spkiConfig.spkiPinSha256.isBlank()) {
            throw SPKIException("", "SPKI pin not configured")
        }

        val pinned = PinnedTls.socketFactory(spkiConfig.spkiPinSha256, spkiConfig.clientIdentity)
        val body = httpGet(bootstrapUrl(spkiConfig.serverUrl), pinned, spkiConfig.clientIdentity != null)

        val certificates = parsePEMCertificates(body)
        if (certificates.isEmpty()) {
            throw CertificateParseException("No valid certificates in response")
        }

        return CABundleResult(
            bundlePEM = body,
            certificates = certificates.map { it.encoded },
            method = BootstrapMethod.SPKI
        )
    }

    // -------------------------------------------------------------------------
    // Direct HTTPS
    // -------------------------------------------------------------------------

    private fun fetchWithDirect(): CABundleResult {
        val directConfig = config.directConfig
        if (directConfig.serverUrl.isBlank()) {
            throw DirectException("Direct server URL not configured")
        }

        val body = httpGet(bootstrapUrl(directConfig.serverUrl))

        val certificates = parsePEMCertificates(body)
        if (certificates.isEmpty()) {
            throw CertificateParseException("No valid certificates in response")
        }

        return CABundleResult(
            bundlePEM = body,
            certificates = certificates.map { it.encoded },
            method = BootstrapMethod.DIRECT
        )
    }

    // -------------------------------------------------------------------------
    // HTTP helpers
    // -------------------------------------------------------------------------

    /**
     * Fetches [url] over TLS 1.3. The server is verified by [pinned] when it is
     * given, and by the system trust store otherwise. With [twoSided] it also
     * fails if the server did not take the client's certificate. A redirect is
     * refused with a [RedirectRefusedException].
     */
    private fun httpGet(url: URL, pinned: SSLSocketFactory? = null, twoSided: Boolean = false): ByteArray {
        requireTls13Property()
        val connection = url.openConnection() as HttpsURLConnection
        // A ResponseCache would answer without a handshake, so nothing would verify the server.
        connection.useCaches = false
        // Java would send the request to the destination before this code could check that server.
        connection.instanceFollowRedirects = false

        connection.connectTimeout = config.timeoutSeconds * 1000
        connection.readTimeout = config.timeoutSeconds * 1000
        connection.requestMethod = "GET"
        if (pinned != null) {
            connection.sslSocketFactory = pinned
            // The pin names the server's key, so the name in the certificate adds nothing.
            connection.hostnameVerifier = HostnameVerifier { _, _ -> true }
        } else {
            connection.sslSocketFactory = Tls13SocketFactory(connection.sslSocketFactory)
        }

        try {
            if (twoSided) {
                // Before the request is sent.
                connection.connect()
                PinnedTls.requirePresented(connection.localCertificates)
            }
            val responseCode = connection.responseCode
            // Java may have sent the request again to the same server, on a new connection.
            if (twoSided) PinnedTls.requirePresented(connection.localCertificates)
            if (responseCode in REDIRECTS) throw RedirectRefusedException(responseCode)
            if (responseCode != HttpURLConnection.HTTP_OK) {
                val message = connection.errorStream?.use { String(readUpTo(it, MAX_ERROR_SIZE), Charsets.UTF_8).trim() }
                throw DirectException(message?.ifEmpty { null } ?: "Server returned error", responseCode)
            }

            val body = connection.inputStream.use { readUpTo(it, MAX_RESPONSE_SIZE + 1) }
            if (body.size > MAX_RESPONSE_SIZE) {
                throw DirectException("Response is over $MAX_RESPONSE_SIZE bytes")
            }
            if (body.isEmpty()) throw DirectException("Empty response from $url")
            // Java 17 reports no error when the connection ends inside the body.
            val announced = connection.contentLengthLong
            if (body.size < announced) {
                throw DirectException("Response ended after ${body.size} of $announced bytes")
            }
            return body
        } catch (e: TrustStrapException) {
            throw e
        } catch (e: Exception) {
            generateSequence<Throwable>(e) { it.cause }.take(MAX_CAUSES)
                .filterIsInstance<SPKIException>().firstOrNull()?.let { throw it }
            throw DirectException("Network error fetching from $url", cause = e)
        } finally {
            connection.disconnect()
        }
    }

    /**
     * Java applies the `https.protocols` property after the socket factory, so
     * the property could turn an older version on again.
     */
    private fun requireTls13Property() {
        val protocols = System.getProperty("https.protocols") ?: return
        if (protocols.split(",").any { it.trim() != Tls13SocketFactory.PROTOCOL }) {
            throw ConfigException("the https.protocols property must be ${Tls13SocketFactory.PROTOCOL} or unset")
        }
    }

    private fun readUpTo(input: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (out.size() < limit) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    // -------------------------------------------------------------------------
    // Certificate parsing
    // -------------------------------------------------------------------------

    private fun parsePEMCertificates(pemData: ByteArray): List<X509Certificate> {
        val pemString = String(pemData, Charsets.UTF_8)
        val certFactory = CertificateFactory.getInstance("X.509")
        val certificates = mutableListOf<X509Certificate>()

        var startIndex = 0
        while (true) {
            val beginIndex = pemString.indexOf(PEM_CERT_BEGIN, startIndex)
            if (beginIndex == -1) break
            val endIndex = pemString.indexOf(PEM_CERT_END, beginIndex)
            if (endIndex == -1) break

            val certPem = pemString.substring(beginIndex, endIndex + PEM_CERT_END.length)
            try {
                val cert = certFactory.generateCertificate(
                    ByteArrayInputStream(certPem.toByteArray(Charsets.UTF_8))
                ) as X509Certificate
                certificates.add(cert)
            } catch (e: Exception) {
                logger.warning("Failed to parse certificate: ${e.message}")
            }

            startIndex = endIndex + PEM_CERT_END.length
        }

        return certificates
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    /** Every method verifies its server, so only an `https` URL is a server. */
    private fun bootstrapUrl(serverUrl: String): URL {
        val url = try {
            URL(serverUrl.trimEnd('/') + BOOTSTRAP_PATH)
        } catch (e: MalformedURLException) {
            throw ConfigException("the server URL is not valid", e)
        }
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw ConfigException("the server URL must be https")
        }
        return url
    }
}
