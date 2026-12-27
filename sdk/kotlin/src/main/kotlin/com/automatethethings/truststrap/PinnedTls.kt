/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.error.ClientCertificateNotRequestedException
import com.automatethethings.truststrap.error.ConfigException
import com.automatethethings.truststrap.error.SPKIException
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedTrustManager

/**
 * The certificate and private key a client presents in the two-sided pinned
 * form. The server checks the pin of the certificate's key; it validates no
 * chain, so a self-signed certificate is enough.
 *
 * @property certificateChain The chain, the end-entity certificate first.
 * @property privateKey The key of the first certificate.
 */
class ClientIdentity(val certificateChain: List<X509Certificate>, val privateKey: PrivateKey) {

    init {
        if (certificateChain.isEmpty()) {
            throw ConfigException("a client identity needs a certificate")
        }
    }

    /** The SPKI pin to configure on the server for this client. */
    val spkiPin: String get() = PinnedTls.spkiPin(certificateChain[0])

    /** Names the pin and never the key. */
    override fun toString(): String = "ClientIdentity(spkiPin=$spkiPin)"

    companion object {
        /**
         * Reads an identity from PEM text: one or more certificates, and one
         * unencrypted PKCS#8 private key (`BEGIN PRIVATE KEY`). Text around
         * the PEM blocks is ignored.
         *
         * @throws ConfigException If either text cannot be read, holds a PEM
         * block that is cut off or damaged, or has more than one private key.
         */
        fun fromPem(certificatePem: String, privateKeyPem: String): ClientIdentity {
            try {
                val chain = pemBlocks(certificatePem, CERTIFICATE_LABEL).map { certificate(it) }
                if (chain.isEmpty()) {
                    throw ConfigException("the client certificate PEM holds no certificate")
                }
                val keys = pemBlocks(privateKeyPem, PKCS8_LABEL)
                if (keys.size != 1) {
                    throw ConfigException("the client key PEM holds ${keys.size} PKCS#8 private keys, want one")
                }
                val der = Base64.getDecoder().decode(keys[0])
                try {
                    val key = KeyFactory.getInstance(chain[0].publicKey.algorithm)
                        .generatePrivate(PKCS8EncodedKeySpec(der))
                    return ClientIdentity(chain, key)
                } finally {
                    der.fill(0)
                }
            } catch (e: GeneralSecurityException) {
                throw ConfigException("the client identity cannot be read", e)
            } catch (e: IllegalArgumentException) {
                throw ConfigException("the client identity cannot be read", e)
            }
        }

        private const val PKCS8_LABEL = "PRIVATE KEY"
        private const val CERTIFICATE_LABEL = "CERTIFICATE"
        private const val PEM_BEGIN = "-----BEGIN "
        private const val PEM_END = "-----END "
        private const val PEM_DASHES = "-----"

        /** Parses one certificate from Base64. Bytes after the certificate are an error. */
        private fun certificate(base64: String): X509Certificate {
            val der = Base64.getDecoder().decode(base64)
            val parsed = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            if (!parsed.encoded.contentEquals(der)) {
                throw ConfigException("a client certificate PEM block holds more than a certificate")
            }
            return parsed
        }

        /**
         * Returns the Base64 text of each PEM block of [text] with this [label].
         * A block of any label that is not whole is an error.
         */
        private fun pemBlocks(text: String, label: String): List<String> {
            val found = mutableListOf<String>()
            val body = StringBuilder()
            var open: String? = null
            var last = ""
            for (line in text.lineSequence().map { it.trimEnd() }) {
                last = line
                val current = open
                if (current == null) {
                    open = beginLabel(line)
                } else if (line == PEM_END + current + PEM_DASHES) {
                    if (current == label) found += body.toString()
                    body.setLength(0)
                    open = null
                } else {
                    // Blocks with another label are not decoded, so another
                    // marker inside a block is looked for here.
                    if (PEM_DASHES in line) throw brokenPem()
                    body.append(line)
                }
            }
            if (open != null || (last.isNotEmpty() && PEM_BEGIN.startsWith(last))) throw brokenPem()
            return found
        }

        /** Returns the label if [line] begins a block, and null if it is text. */
        private fun beginLabel(line: String): String? {
            if (PEM_BEGIN !in line && PEM_END !in line) return null
            val label = line.removePrefix(PEM_BEGIN).removeSuffix(PEM_DASHES)
            if (label.isEmpty() || PEM_DASHES in label || line != PEM_BEGIN + label + PEM_DASHES) throw brokenPem()
            return label
        }

        private fun brokenPem() = ConfigException("the client identity PEM has a block that is cut off or damaged")
    }
}

/**
 * TLS 1.3 with the peer verified by its SPKI pin.
 *
 * The pin is the SHA-256 of the SubjectPublicKeyInfo in the certificate whose
 * key the peer proves in the handshake. A pin that matches another certificate
 * the peer sends does not verify. No chain, name or date is checked.
 */
object PinnedTls {

    /** The hash of a pin. It is named here only. */
    private const val PIN_HASH = "SHA-256"

    /** The length of a pin in hex digits. */
    private const val PIN_HEX_LENGTH = 64

    private const val DEFAULT_TIMEOUT_MILLIS = 10_000

    /** Returns the SPKI pin of a certificate as lowercase hex. */
    fun spkiPin(certificate: X509Certificate): String =
        MessageDigest.getInstance(PIN_HASH).digest(certificate.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }

    /**
     * Returns a factory of TLS 1.3 client sockets that accept only the server
     * whose key has the pin [serverPin]. This is the one-sided form; [connect]
     * is the two-sided one.
     *
     * A server with another key fails the handshake, and the cause of the
     * `SSLException` is an [SPKIException].
     *
     * @throws ConfigException If the pin is not 64 hex digits.
     */
    fun socketFactory(serverPin: String): SSLSocketFactory = socketFactory(serverPin, null)

    /**
     * Opens a two-sided session: the server's key has the pin [serverPin], and
     * the server asked for the client's certificate and got the one of
     * [identity]. The handshake is complete when this returns.
     *
     * In TLS 1.3 a client finishes its handshake before the server has checked
     * the client's certificate, so a client the server refuses learns it from
     * the first read.
     *
     * @param timeoutMillis Bounds the connect and each read of the handshake,
     * and stays the read timeout of the socket. Zero means no limit.
     * @throws ConfigException If the pin is not 64 hex digits, or the platform
     * cannot use the identity.
     * @throws ClientCertificateNotRequestedException If the server did not take
     * the client's certificate. The socket is closed.
     * @throws java.io.IOException If the connection or the handshake fails. With
     * another server key, its cause is an [SPKIException].
     */
    fun connect(
        host: String,
        port: Int,
        serverPin: String,
        identity: ClientIdentity,
        timeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS
    ): SSLSocket {
        val factory = socketFactory(serverPin, identity)
        val raw = Socket()
        try {
            raw.connect(InetSocketAddress(host, port), timeoutMillis)
            raw.soTimeout = timeoutMillis
            val socket = factory.createSocket(raw, host, port, true) as SSLSocket
            socket.startHandshake()
            requirePresented(socket.session.localCertificates)
            return socket
        } catch (e: Exception) {
            raw.close()
            throw e
        }
    }

    /**
     * Checks the certificates this side sent in a finished handshake. There are
     * none when the server did not ask, and then the session is one-sided.
     */
    internal fun requirePresented(sent: Array<out Certificate>?) {
        if (sent.isNullOrEmpty()) throw ClientCertificateNotRequestedException()
    }

    /**
     * As the public function, and with an [identity] the sockets present it if
     * the server asks. The caller must then pass what was sent to
     * [requirePresented].
     */
    internal fun socketFactory(serverPin: String, identity: ClientIdentity?): SSLSocketFactory {
        val pin = normalizePin(serverPin)
        try {
            val context = SSLContext.getInstance("TLSv1.3")
            context.init(
                identity?.let { keyManagers(it) },
                arrayOf<TrustManager>(PinTrustManager(pin)),
                SecureRandom()
            )
            return Tls13SocketFactory(context.socketFactory)
        } catch (e: GeneralSecurityException) {
            throw ConfigException("the platform cannot set up pinned TLS 1.3", e)
        }
    }

    private fun normalizePin(pin: String): String {
        val normalized = pin.trim().lowercase()
        if (normalized.length != PIN_HEX_LENGTH || normalized.any { it !in '0'..'9' && it !in 'a'..'f' }) {
            throw ConfigException("SPKI pin must be $PIN_HEX_LENGTH hex characters ($PIN_HASH)")
        }
        return normalized
    }

    private fun keyManagers(identity: ClientIdentity): Array<KeyManager> {
        // The store lives in memory only, so its password protects nothing.
        val password = "memory-only".toCharArray()
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry("client", identity.privateKey, password, identity.certificateChain.toTypedArray())
        val factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        factory.init(store, password)
        return factory.keyManagers
    }

    /** Accepts a server by the pin of its end-entity certificate alone. */
    private class PinTrustManager(private val pin: String) : X509ExtendedTrustManager() {

        private fun check(chain: Array<out X509Certificate>?) {
            val endEntity = chain?.firstOrNull()
                ?: throw CertificateException("no server certificate", SPKIException(pin))
            val actual = spkiPin(endEntity)
            if (!MessageDigest.isEqual(actual.toByteArray(), pin.toByteArray())) {
                throw CertificateException("SPKI pin mismatch", SPKIException(pin, actual))
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = check(chain)

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) =
            check(chain)

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) =
            check(chain)

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = refuseClient()

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) =
            refuseClient()

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) =
            refuseClient()

        private fun refuseClient(): Nothing = throw CertificateException("this side is a client only")

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
}

/** Limits every socket of [delegate] to TLS 1.3. */
internal class Tls13SocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {

    private fun limit(socket: Socket): Socket {
        (socket as SSLSocket).enabledProtocols = arrayOf(PROTOCOL)
        return socket
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
    override fun createSocket(): Socket = limit(delegate.createSocket())
    override fun createSocket(s: Socket, host: String?, port: Int, autoClose: Boolean): Socket =
        limit(delegate.createSocket(s, host, port, autoClose))
    override fun createSocket(host: String, port: Int): Socket = limit(delegate.createSocket(host, port))
    override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket =
        limit(delegate.createSocket(host, port, localHost, localPort))
    override fun createSocket(host: InetAddress, port: Int): Socket = limit(delegate.createSocket(host, port))
    override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress?, localPort: Int): Socket =
        limit(delegate.createSocket(host, port, localHost, localPort))

    companion object {
        /** The one protocol version this library speaks. */
        const val PROTOCOL = "TLSv1.3"
    }
}
