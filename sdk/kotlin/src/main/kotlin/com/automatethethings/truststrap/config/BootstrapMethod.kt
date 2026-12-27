package com.automatethethings.truststrap.config

enum class BootstrapMethod(val displayName: String, val description: String) {
    DANE("DANE (DNS-based)", "Uses TLSA DNS records with DNSSEC validation for strongest verification"),
    SPKI("SPKI Pinning", "TLS 1.3 with the server verified by the pin of its public key"),
    DIRECT("Direct HTTPS", "Standard HTTPS using system trust store (fallback)");

    companion object {
        val DEFAULT_ORDER = listOf(DANE, SPKI, DIRECT)
        fun fromName(name: String): BootstrapMethod? = entries.find { it.name.equals(name, ignoreCase = true) }
    }
}
