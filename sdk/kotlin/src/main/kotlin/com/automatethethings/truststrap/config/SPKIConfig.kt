package com.automatethethings.truststrap.config

import com.automatethethings.truststrap.ClientIdentity

/**
 * Settings of the SPKI-pinned method.
 *
 * @property serverUrl The `https` URL of the bootstrap server.
 * @property spkiPinSha256 The SHA-256 of the server's public key, 64 hex digits.
 * @property clientIdentity The client's certificate and key, for a server that
 * pins its client. A server that does not ask for the certificate is refused.
 * Null means the one-sided form.
 */
data class SPKIConfig(
    val serverUrl: String = "",
    val spkiPinSha256: String = "",
    val clientIdentity: ClientIdentity? = null
)
