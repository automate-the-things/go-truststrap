/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.automatethethings.truststrap

import com.automatethethings.truststrap.error.PinFormatException
import com.automatethethings.truststrap.error.PinHashNotAllowedException
import com.automatethethings.truststrap.error.UnknownPinHashException
import java.security.MessageDigest
import java.security.cert.X509Certificate

/**
 * The hashes a pin may be made with. This is the one list of them.
 *
 * @property canonicalName The name in a pin. It is matched exactly, case
 * included, and it is also the name of the platform's `MessageDigest`.
 * @property digestBytes The length of a digest.
 */
enum class PinHash(val canonicalName: String, val digestBytes: Int) {
    SHA_256("SHA-256", 32),
    SHA_384("SHA-384", 48),
    SHA_512("SHA-512", 64);

    override fun toString(): String = canonicalName

    companion object {
        /** The hash of a pin that states none. */
        val DEFAULT = SHA_256

        /**
         * Returns the hash with this name.
         *
         * @throws UnknownPinHashException If no hash has it.
         */
        fun parse(name: String): PinHash =
            entries.firstOrNull { it.canonicalName == name } ?: throw UnknownPinHashException(name)
    }
}

/**
 * The hash of a peer's SubjectPublicKeyInfo, with the hash it was made with.
 *
 * As text it is the hash name, a colon and the digest in hex, as in
 * `SHA-384:ab12...`. A pin that is only a digest is under [PinHash.DEFAULT].
 */
class SpkiPin private constructor(val hash: PinHash, private val digest: ByteArray) {

    /** Reports whether [certificate] carries the pinned key. The comparison is constant-time. */
    fun matches(certificate: X509Certificate): Boolean =
        MessageDigest.isEqual(of(certificate, hash).digest, digest)

    /** The pin as [parse] reads it. A pin under [PinHash.DEFAULT] is the digest alone. */
    override fun toString(): String {
        val hex = digest.joinToString("") { "%02x".format(it) }
        return if (hash == PinHash.DEFAULT) hex else "$hash$SEPARATOR$hex"
    }

    override fun equals(other: Any?): Boolean =
        other is SpkiPin && other.hash == hash && MessageDigest.isEqual(other.digest, digest)

    override fun hashCode(): Int = 31 * hash.hashCode() + digest.contentHashCode()

    companion object {
        private const val SEPARATOR = ':'

        /** Computes the pin of a certificate's key. */
        fun of(certificate: X509Certificate, hash: PinHash = PinHash.DEFAULT): SpkiPin =
            SpkiPin(hash, MessageDigest.getInstance(hash.canonicalName).digest(certificate.publicKey.encoded))

        /**
         * Reads a pin. [allowedHashes] limits the hashes that are accepted; an
         * empty set accepts every [PinHash]. The hash is checked before the
         * digest is looked at.
         *
         * @throws UnknownPinHashException If the pin names an unknown hash.
         * @throws PinHashNotAllowedException If its hash is not in [allowedHashes].
         * @throws PinFormatException If the digest is not hex of the right length.
         */
        fun parse(pin: String, allowedHashes: Set<PinHash> = emptySet()): SpkiPin {
            val text = pin.trim()
            val separator = text.indexOf(SEPARATOR)
            val hash = if (separator < 0) PinHash.DEFAULT else PinHash.parse(text.substring(0, separator))
            if (allowedHashes.isNotEmpty() && hash !in allowedHashes) {
                throw PinHashNotAllowedException(hash, allowedHashes)
            }
            val hex = text.substring(separator + 1)
            if (hex.length != hash.digestBytes * 2 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
                throw PinFormatException(hash)
            }
            return SpkiPin(hash, ByteArray(hash.digestBytes) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
        }
    }
}
