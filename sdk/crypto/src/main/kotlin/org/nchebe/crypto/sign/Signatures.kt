package org.nchebe.crypto.sign

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * Signature algorithms are named by identifier, never hard-wired, so a stronger parameter set
 * (or a successor to ML-DSA) can be added without changing any stored format: crypto-agility.
 */
enum class SignatureAlgorithm(val id: String, val postQuantum: Boolean) {
    ECDSA_P256_SHA256("ecdsa-p256-sha256", postQuantum = false),
    ML_DSA_65("ml-dsa-65", postQuantum = true),
    ML_DSA_87("ml-dsa-87", postQuantum = true);

    companion object {
        fun fromId(id: String) = entries.firstOrNull { it.id == id } ?: throw IllegalArgumentException("unknown signature algorithm: $id")
    }
}

/**
 * A public key in canonical form: X.509 SubjectPublicKeyInfo DER for ECDSA, raw FIPS 204
 * encoding for ML-DSA (Android Keystore returns SPKI; see [SignatureVerifier.mlDsaRawFromSpki]).
 */
class PublicKeyRef(val algorithm: SignatureAlgorithm, val encoded: ByteArray) {
    override fun equals(other: Any?) = other is PublicKeyRef && other.algorithm == algorithm && other.encoded.contentEquals(encoded)
    override fun hashCode() = 31 * algorithm.hashCode() + encoded.contentHashCode()
}

/** Anything that can sign: a software key here, or an Android Keystore key in the app. */
interface MessageSigner {
    val algorithm: SignatureAlgorithm
    val publicKey: PublicKeyRef

    /** True when the private key never leaves secure hardware (TEE or StrongBox). */
    val hardwareBacked: Boolean
    fun sign(message: ByteArray): ByteArray
}

object SignatureVerifier {
    fun verify(key: PublicKeyRef, message: ByteArray, signature: ByteArray): Boolean = try {
        when (key.algorithm) {
            SignatureAlgorithm.ECDSA_P256_SHA256 -> {
                val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(key.encoded))
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(pub); update(message); verify(signature)
                }
            }
            SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87 -> {
                val s = MLDSASigner()
                s.init(false, MLDSAPublicKeyParameters(mlDsaParams(key.algorithm), key.encoded))
                s.update(message, 0, message.size)
                s.verifySignature(signature)
            }
        }
    } catch (_: Exception) {
        false // malformed keys or signatures verify as false, never as an exception path an attacker can probe
    }

    /** Extracts the raw ML-DSA public key from an X.509 SubjectPublicKeyInfo (as Keystore returns it). */
    fun mlDsaRawFromSpki(spki: ByteArray): ByteArray =
        SubjectPublicKeyInfo.getInstance(spki).publicKeyData.bytes

    internal fun mlDsaParams(alg: SignatureAlgorithm): MLDSAParameters = when (alg) {
        SignatureAlgorithm.ML_DSA_65 -> MLDSAParameters.ml_dsa_65
        SignatureAlgorithm.ML_DSA_87 -> MLDSAParameters.ml_dsa_87
        else -> throw IllegalArgumentException("not ML-DSA")
    }
}

/**
 * Software ML-DSA (FIPS 204) through Bouncy Castle. Used where Android Keystore has no ML-DSA
 * (before Android 17) and on the JVM. Apps must label such keys "not hardware-backed".
 */
class SoftwareMlDsaSigner private constructor(
    override val algorithm: SignatureAlgorithm,
    private val priv: MLDSAPrivateKeyParameters,
) : MessageSigner {
    override val publicKey = PublicKeyRef(algorithm, priv.publicKeyParameters.encoded)
    override val hardwareBacked = false

    override fun sign(message: ByteArray): ByteArray {
        val s = MLDSASigner()
        s.init(true, ParametersWithRandom(priv, random))
        s.update(message, 0, message.size)
        return s.generateSignature()
    }

    /** The 32-byte FIPS 204 seed: the whole private key. Wrap it before storing; zero after use. */
    fun seed(): ByteArray = priv.seed

    companion object {
        private val random = SecureRandom()

        fun generate(alg: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65): SoftwareMlDsaSigner {
            val gen = MLDSAKeyPairGenerator()
            gen.init(MLDSAKeyGenerationParameters(random, SignatureVerifier.mlDsaParams(alg)))
            return SoftwareMlDsaSigner(alg, gen.generateKeyPair().private as MLDSAPrivateKeyParameters)
        }

        fun fromSeed(seed: ByteArray, alg: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65): SoftwareMlDsaSigner {
            require(seed.size == 32) { "ML-DSA seed must be 32 bytes" }
            return SoftwareMlDsaSigner(alg, MLDSAPrivateKeyParameters(SignatureVerifier.mlDsaParams(alg), seed))
        }
    }
}

/** ECDSA P-256 through the platform JCA. On Android the app uses a Keystore key instead. */
class JcaEcdsaSigner(
    private val privateKey: PrivateKey,
    publicKeySpki: ByteArray,
    override val hardwareBacked: Boolean = false,
) : MessageSigner {
    override val algorithm = SignatureAlgorithm.ECDSA_P256_SHA256
    override val publicKey = PublicKeyRef(algorithm, publicKeySpki)

    override fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run { initSign(privateKey); update(message); sign() }

    companion object {
        fun generate(): JcaEcdsaSigner {
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            return JcaEcdsaSigner(kp.private, kp.public.encoded)
        }
    }
}
