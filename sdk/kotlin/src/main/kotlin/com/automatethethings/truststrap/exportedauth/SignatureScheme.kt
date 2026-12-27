package com.automatethethings.truststrap.exportedauth

import com.automatethethings.truststrap.error.InvalidSignatureException
import com.automatethethings.truststrap.error.SigningFailedException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * The size in bits of the largest RSA key that may sign or whose signature is checked. It bounds the
 * work a peer can cause.
 */
private const val MAX_RSA_BITS = 8192

private const val EC_KEY = "06072a8648ce3d0201"
private const val RSA_KEY = "06092a864886f70d0101010500"
private const val ML_DSA_KEY = "06096086480165030403"

/**
 * A TLS signature scheme that the SDK can use in a TLS 1.3 CertificateVerify message (RFC 8446 section
 * 4.4.3). RSASSA-PKCS1-v1_5 and SHA-1 are not among them (RFC 9261 section 5.2.2), and neither are
 * Ed448 and the schemes for RSASSA-PSS keys (rsa_pss_pss). An RSA key must also be long enough for the
 * hash of the scheme and a salt of the same length.
 *
 * The installed security providers do the work, so a scheme can be missing: see [isSupported].
 *
 * @property value the number of the scheme in the IANA registry of TLS signature schemes
 */
enum class SignatureScheme(
    val value: Int,
    private val algorithm: String,
    /** The DER content of the AlgorithmIdentifier of the keys the scheme fits. */
    private val keyIdentifier: String,
    /** The hash length of an RSASSA-PSS scheme, or zero. */
    private val pssHashSize: Int = 0,
) {
    /** ML-DSA-44 (FIPS 204). */
    ML_DSA_44(0x0904, "ML-DSA-44", ML_DSA_KEY + "11"),

    /** ML-DSA-65 (FIPS 204). */
    ML_DSA_65(0x0905, "ML-DSA-65", ML_DSA_KEY + "12"),

    /** ML-DSA-87 (FIPS 204). */
    ML_DSA_87(0x0906, "ML-DSA-87", ML_DSA_KEY + "13"),

    /** ECDSA with a key on the curve P-256, and SHA-256. */
    ECDSA_SECP256R1_SHA256(0x0403, "SHA256withECDSA", EC_KEY + "06082a8648ce3d030107"),

    /** ECDSA with a key on the curve P-384, and SHA-384. */
    ECDSA_SECP384R1_SHA384(0x0503, "SHA384withECDSA", EC_KEY + "06052b81040022"),

    /** ECDSA with a key on the curve P-521, and SHA-512. */
    ECDSA_SECP521R1_SHA512(0x0603, "SHA512withECDSA", EC_KEY + "06052b81040023"),

    /** Ed25519. */
    ED25519(0x0807, "Ed25519", "06032b6570"),

    /** RSASSA-PSS with SHA-256 and an ordinary RSA key (rsaEncryption) of at most 8192 bits. */
    RSA_PSS_RSAE_SHA256(0x0804, "SHA256withRSA/PSS", RSA_KEY, 32),

    /** RSASSA-PSS with SHA-384 and an ordinary RSA key (rsaEncryption) of at most 8192 bits. */
    RSA_PSS_RSAE_SHA384(0x0805, "SHA384withRSA/PSS", RSA_KEY, 48),

    /** RSASSA-PSS with SHA-512 and an ordinary RSA key (rsaEncryption) of at most 8192 bits. */
    RSA_PSS_RSAE_SHA512(0x0806, "SHA512withRSA/PSS", RSA_KEY, 64);

    private val isMlDsa: Boolean get() = keyIdentifier.startsWith(ML_DSA_KEY)

    /** Whether a security provider that is installed now implements the scheme. Each read looks again. */
    val isSupported: Boolean
        get() = try {
            newSignature()
            if (isMlDsa) KeyFactory.getInstance(algorithm)
            true
        } catch (_: GeneralSecurityException) {
            false
        }

    /** Whether the scheme can be used with [key]. An ECDSA scheme fits the keys of its own curve only. */
    internal fun fits(key: PublicKey): Boolean {
        if (keyIdentifier != algorithmIdentifier(key.encoded ?: return false)) return false
        if (pssHashSize == 0) return true
        // RFC 8017 section 9.1.1: the encoded message holds the hash, a salt of the same length
        // and two more octets.
        val bits = (key as? RSAPublicKey ?: return false).modulus.bitLength()
        return bits <= MAX_RSA_BITS && (bits + 7) / 8 >= 2 * pssHashSize + 2
    }

    /**
     * Signs [content] (RFC 8446 section 4.4.3).
     *
     * @throws SigningFailedException if the security provider throws an exception, which is the cause
     */
    internal fun sign(key: PrivateKey, content: ByteArray): ByteArray = try {
        val signature = newSignature()
        signature.initSign(key)
        setParameters(signature)
        signature.update(content)
        signature.sign()
    } catch (e: Exception) {
        throw SigningFailedException(e)
    }

    /**
     * Checks [signature] over [content] (RFC 8446 section 4.4.3).
     *
     * @throws InvalidSignatureException if the scheme does not fit [key], the security provider throws an
     *   exception, which is then the cause, or the signature is wrong
     */
    internal fun verify(key: PublicKey, content: ByteArray, signature: ByteArray) {
        if (!fits(key)) throw InvalidSignatureException()
        val valid = try {
            val verifier = newSignature()
            // A certificate parser that does not know ML-DSA gives a key that only holds the encoding.
            verifier.initVerify(
                if (isMlDsa) KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(key.encoded)) else key,
            )
            setParameters(verifier)
            verifier.update(content)
            verifier.verify(signature)
        } catch (e: Exception) {
            throw InvalidSignatureException(e)
        }
        if (!valid) throw InvalidSignatureException()
    }

    /** Android names RSASSA-PSS with its hash; the JDK has one name that takes parameters. */
    private fun newSignature(): Signature = try {
        Signature.getInstance(algorithm)
    } catch (e: GeneralSecurityException) {
        if (pssHashSize == 0) throw e
        Signature.getInstance(JDK_PSS)
    }

    /**
     * Sets the parameters of the JDK's RSASSA-PSS: MGF1 with the hash of the scheme, and a salt as
     * long as the hash (RFC 8446 section 4.2.3). They are the defaults under the Android names. It
     * is called after the key is set, because the key selects the provider.
     */
    private fun setParameters(signature: Signature) {
        if (signature.algorithm != JDK_PSS) return
        val hash = "SHA-${pssHashSize * 8}"
        signature.setParameter(PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(hash), pssHashSize, 1))
    }

    companion object {
        private const val JDK_PSS = "RSASSA-PSS"

        /**
         * Returns the schemes that the installed security providers implement now, in the order of the
         * entries of [SignatureScheme]. It is not a recommendation.
         */
        fun supported(): List<SignatureScheme> = entries.filter { it.isSupported }

        internal fun of(value: Int): SignatureScheme? = entries.find { it.value == value }
    }
}

/**
 * Returns the content of the AlgorithmIdentifier of a SubjectPublicKeyInfo in hexadecimal: SEQUENCE {
 * SEQUENCE { algorithm, parameters }, BIT STRING }. It is empty if the
 * content has more than 127 bytes, which is longer than any known here, or if the input ends too early.
 */
private fun algorithmIdentifier(publicKeyInfo: ByteArray): String {
    val outerLength = publicKeyInfo.getOrElse(1) { return "" }.toInt()
    val inner = if (outerLength >= 0) 2 else 2 + (outerLength and 0x7f)
    val length = publicKeyInfo.getOrElse(inner + 1) { return "" }.toInt()
    val start = inner + 2
    if (length < 0 || start + length > publicKeyInfo.size) return ""
    return publicKeyInfo.copyOfRange(start, start + length).toHex()
}

internal fun ByteArray.toHex(): String = joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
