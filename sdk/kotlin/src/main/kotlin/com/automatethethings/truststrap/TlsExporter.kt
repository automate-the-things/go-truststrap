/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.error.ExporterUnavailableException
import java.lang.reflect.InvocationTargetException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket

/**
 * The tls-exporter channel binding of a TLS 1.3 session (RFC 9266).
 *
 * The value is the same on both ends of one session and differs between
 * sessions, so a caller can bind application data to the session it is sent on.
 * It equals the value of the Go library's `spkipin.Exporter` on the other end.
 *
 * The platform computes it: Android from API level 31, and Java from release 25.
 */
object TlsExporter {

    /** The length in bytes of the value. */
    const val SIZE = 32

    private const val LABEL = "EXPORTER-Channel-Binding"

    /**
     * Returns the channel binding of the session on [socket]. It completes the
     * handshake first if the socket has not done so.
     *
     * @throws ExporterUnavailableException If the session is not TLS 1.3 or the
     * platform has no exporter.
     */
    fun channelBinding(socket: SSLSocket): ByteArray {
        val session = socket.session
        if (session.protocol != Tls13SocketFactory.PROTOCOL) {
            throw ExporterUnavailableException("the session is ${session.protocol}")
        }
        val value = try {
            android(socket) ?: java(session)
        } catch (e: InvocationTargetException) {
            throw ExporterUnavailableException("the platform refused", e.targetException)
        } catch (e: ReflectiveOperationException) {
            throw ExporterUnavailableException("this platform has no TLS exporter", e)
        }
        if (value == null || value.size != SIZE) {
            throw ExporterUnavailableException("the platform returned no value")
        }
        return value
    }

    // Both calls go through reflection: the library compiles for Java 17 and
    // for Android, and neither has the other's method.

    private fun android(socket: SSLSocket): ByteArray? {
        val sockets = try {
            Class.forName("android.net.ssl.SSLSockets")
        } catch (e: ClassNotFoundException) {
            return null
        }
        return sockets.getMethod(
            "exportKeyingMaterial",
            SSLSocket::class.java, String::class.java, ByteArray::class.java, Int::class.javaPrimitiveType
        ).invoke(null, socket, LABEL, ByteArray(0), SIZE) as ByteArray?
    }

    private fun java(session: SSLSession): ByteArray? =
        Class.forName("javax.net.ssl.ExtendedSSLSession").getMethod(
            "exportKeyingMaterialData",
            String::class.java, ByteArray::class.java, Int::class.javaPrimitiveType
        ).invoke(session, LABEL, ByteArray(0), SIZE) as ByteArray?
}
