package com.automatethethings.truststrap.exportedauth

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Security
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket

internal val P256 = SignatureScheme.ECDSA_SECP256R1_SHA256

/** The DER values of a Key Usage extension. */
internal val DIGITAL_SIGNATURE = byteArrayOf(3, 2, 7, 0x80.toByte())
internal val KEY_AGREEMENT = byteArrayOf(3, 2, 3, 8)

internal class Identity(val certificate: X509Certificate, val key: PrivateKey) {
    val chain get() = listOf(certificate)
}

/** Adds ML-DSA, after the providers of the JDK. */
internal fun installBouncyCastle() {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) Security.addProvider(BouncyCastleProvider())
}

private val rsaKey: KeyPair by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }

internal fun newKey(scheme: SignatureScheme): KeyPair {
    fun ec(curve: String) =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
    return when (scheme) {
        SignatureScheme.ECDSA_SECP256R1_SHA256 -> ec("secp256r1")
        SignatureScheme.ECDSA_SECP384R1_SHA384 -> ec("secp384r1")
        SignatureScheme.ECDSA_SECP521R1_SHA512 -> ec("secp521r1")
        SignatureScheme.ED25519 -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        SignatureScheme.ML_DSA_44 -> KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair()
        SignatureScheme.ML_DSA_65 -> KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair()
        SignatureScheme.ML_DSA_87 -> KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair()
        else -> rsaKey
    }
}

/** A certificate for [key], issued by a throwaway key. [keyUsage] is the DER value of the extension. */
internal fun newIdentity(key: KeyPair, keyUsage: ByteArray? = DIGITAL_SIGNATURE): Identity {
    val name = X500Name("CN=peer.example")
    val builder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000), name, key.public)
    if (keyUsage != null) builder.addExtension(ASN1ObjectIdentifier("2.5.29.15"), true, keyUsage)
    val issuer = if (key.private.algorithm == "EC") key else newKey(P256)
    val encoded = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuer.private)).encoded
    return Identity(
        java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(encoded.inputStream()) as X509Certificate,
        key.private,
    )
}

private val identities = ConcurrentHashMap<SignatureScheme, Identity>()

internal fun identity(scheme: SignatureScheme = P256): Identity =
    identities.getOrPut(scheme) { newIdentity(newKey(scheme)) }

/** Stands for the exporter of a connection: both endpoints have the same [secret]. */
internal class FakeExporter(private val secret: String) : TlsExporter {
    override fun export(label: String, context: ByteArray, length: Int): ByteArray {
        require(context.isEmpty())
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA512"))
        return mac.doFinal(label.toByteArray()).copyOf(length)
    }
}

internal class Endpoints(val client: ExportedAuthConnection, val server: ExportedAuthConnection) {
    fun of(role: Role) = if (role == Role.CLIENT) client else server
}

/** Both endpoints of one connection. */
internal fun endpoints(
    vararg schemes: SignatureScheme = arrayOf(P256),
    secret: String = "connection",
    suite: Int = 0x1301,
): Endpoints {
    fun endpoint(role: Role) =
        ExportedAuthConnection.fromExporter(role, schemes.toList(), 0x0304, suite, FakeExporter(secret))
    return Endpoints(endpoint(Role.CLIENT), endpoint(Role.SERVER))
}

/** Has the methods of android.net.ssl.SSLSockets and SSLEngines. */
@Suppress("unused", "UNUSED_PARAMETER")
object FakePlatform {
    @JvmStatic
    fun exportKeyingMaterial(socket: SSLSocket, label: String, context: ByteArray, length: Int): ByteArray? =
        if (socket.isClosed) null else FakeExporter("platform").export(label, context, length)

    @JvmStatic
    fun exportKeyingMaterial(engine: SSLEngine, label: String, context: ByteArray, length: Int): ByteArray? =
        throw IllegalArgumentException("not a supported engine")
}
