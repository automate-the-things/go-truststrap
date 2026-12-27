package com.automatethethings.truststrap.result

import com.automatethethings.truststrap.config.BootstrapMethod

/**
 * A CA bundle that [com.automatethethings.truststrap.TrustStrapClient] fetched.
 *
 * Two results are equal when all four properties are, and the arrays are compared by content. The
 * arrays are not copied: do not change them, above all when the result is a key in a map or a set.
 *
 * @property bundlePEM the bundle as the server sent it, in PEM. It can hold blocks that are not in
 * [certificates]. With [BootstrapMethod.NOISE] it is empty if the server sent none.
 * @property certificates the certificates in DER, in the order the server sent them. The client leaves
 * out an entry that it cannot decode, and logs a warning. With [BootstrapMethod.NOISE] they come from a
 * list of their own in the answer, not from [bundlePEM]; only their Base64 encoding is checked, and the
 * list can be empty. With every other method each one parses as X.509, and there is at least one.
 * @property method the method that fetched the bundle.
 * @property fetchedAt when the result was made, in milliseconds since 1970-01-01 UTC, by the clock of
 * the local system.
 */
data class CABundleResult(
    val bundlePEM: ByteArray,
    val certificates: List<ByteArray>,
    val method: BootstrapMethod,
    val fetchedAt: Long = System.currentTimeMillis()
) {
    /** The number of [certificates]. */
    val certificateCount: Int get() = certificates.size

    /** Whether there is at least one certificate in [certificates]. It does not look at [bundlePEM]. */
    val isNotEmpty: Boolean get() = certificates.isNotEmpty()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CABundleResult) return false
        if (!bundlePEM.contentEquals(other.bundlePEM)) return false
        if (certificates.size != other.certificates.size) return false
        for (i in certificates.indices) {
            if (!certificates[i].contentEquals(other.certificates[i])) return false
        }
        if (method != other.method) return false
        if (fetchedAt != other.fetchedAt) return false
        return true
    }

    override fun hashCode(): Int {
        var result = bundlePEM.contentHashCode()
        result = 31 * result + certificates.fold(0) { acc, cert -> 31 * acc + cert.contentHashCode() }
        result = 31 * result + method.hashCode()
        result = 31 * result + fetchedAt.hashCode()
        return result
    }

    override fun toString(): String {
        return "CABundleResult(method=$method, certificates=${certificates.size}, bundleSize=${bundlePEM.size}, fetchedAt=$fetchedAt)"
    }
}
