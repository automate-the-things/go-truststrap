package com.automatethethings.truststrap.config

import com.automatethethings.truststrap.ClientIdentity
import com.automatethethings.truststrap.PinHash
import com.automatethethings.truststrap.SpkiPin
import com.automatethethings.truststrap.error.ConfigException

/**
 * Settings of the SPKI-pinned method.
 *
 * @property serverUrl The `https` URL of the bootstrap server.
 * @property spkiPinSha256 The SHA-256 of the server's public key, 64 hex digits.
 * @property clientIdentity The client's certificate and key, for a server that
 * pins its client. Null means the one-sided form.
 * @property spkiPin The pin of the server's public key under any [PinHash], in
 * the form [com.automatethethings.truststrap.SpkiPin] gives. Set this or
 * [spkiPinSha256], not both.
 * @property allowedHashes The hashes the pin may be under. Empty means every
 * [PinHash].
 */
data class SPKIConfig(
    val serverUrl: String = "",
    val spkiPinSha256: String = "",
    val clientIdentity: ClientIdentity? = null,
    val spkiPin: String = "",
    val allowedHashes: Set<PinHash> = emptySet()
) {
    /** Reports whether either pin property is set. */
    fun hasPin(): Boolean = spkiPin.isNotBlank() || spkiPinSha256.isNotBlank()

    /**
     * Returns the pin that is set.
     *
     * @throws ConfigException If both are set, or [spkiPinSha256] states another
     * hash than SHA-256.
     */
    internal fun pin(): String {
        if (spkiPinSha256.isBlank()) return spkiPin
        if (spkiPin.isNotBlank()) throw ConfigException("set spkiPin or spkiPinSha256, not both")
        return SpkiPin.parse(spkiPinSha256, setOf(PinHash.SHA_256)).toString()
    }
}
