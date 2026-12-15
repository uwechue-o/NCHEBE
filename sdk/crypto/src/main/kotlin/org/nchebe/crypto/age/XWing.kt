package org.nchebe.crypto.age

import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters

/**
 * X-Wing: the hybrid KEM combining ML-KEM-768 (FIPS 203) and X25519
 * (draft-connolly-cfrg-xwing-kem), which age's `mlkem768x25519` recipient uses through HPKE.
 *
 * To read the data, an attacker must break both halves: if either holds, the shared secret holds.
 * ML-KEM itself comes from Bouncy Castle. Nothing here invents lattice mathematics.
 */
object XWing {
    const val SEED_SIZE = 32
    const val ML_KEM_PUBLIC_KEY_SIZE = 1184
    const val ML_KEM_CIPHERTEXT_SIZE = 1088
    const val PUBLIC_KEY_SIZE = ML_KEM_PUBLIC_KEY_SIZE + 32   // 1,216 bytes
    const val CIPHERTEXT_SIZE = ML_KEM_CIPHERTEXT_SIZE + 32   // 1,120 bytes
    const val SHARED_SECRET_SIZE = 32

    /** The X-Wing combiner label, ASCII `\.//^\`. */
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)
    private val PARAMS = MLKEMParameters.ml_kem_768

    /** Expanded decapsulation key. The 32-byte seed alone is the whole private key. */
    class Keys internal constructor(
        internal val mlKem: MLKEMPrivateKeyParameters,
        private val xSecret: ByteArray,
        val xPublic: ByteArray,
    ) {
        /** ML-KEM-768 encapsulation key (1,184 B) || X25519 public key (32 B). */
        val publicKey: ByteArray = mlKem.publicKey + xPublic

        internal fun x25519(peer: ByteArray) = Primitives.x25519(xSecret, peer)

        /**
         * Zeroes the X25519 half. Bouncy Castle keeps its own copies of the ML-KEM private
         * values, which the JVM cannot reliably erase; the caller should drop all references.
         */
        fun destroy() = xSecret.fill(0)
    }

    /** One seed, two key pairs: SHAKE256(seed, 96) = ML-KEM seed (d || z) || X25519 secret. */
    fun expand(seed: ByteArray): Keys {
        require(seed.size == SEED_SIZE) { "X-Wing seed must be 32 bytes" }
        val expanded = Primitives.shake256(seed, 96)
        val mlKemSeed = expanded.copyOfRange(0, 64)
        val xSecret = expanded.copyOfRange(64, 96)
        expanded.fill(0)
        val mlKem = MLKEMPrivateKeyParameters(PARAMS, mlKemSeed)
        mlKemSeed.fill(0)
        return Keys(mlKem, xSecret, Primitives.x25519Public(xSecret))
    }

    /** Returns (sharedSecret, ciphertext). The ciphertext is ML-KEM ct (1,088 B) || X25519 ephemeral (32 B). */
    fun encapsulate(publicKey: ByteArray): Pair<ByteArray, ByteArray> {
        val eseed = Primitives.randomBytes(ESEED_SIZE)
        try {
            return encapsulateDerand(publicKey, eseed)
        } finally {
            eseed.fill(0)
        }
    }

    internal const val ESEED_SIZE = 64

    /**
     * Encapsulation with its randomness supplied: [eseed] = ML-KEM message m (32 B) || X25519
     * ephemeral secret (32 B), as in the draft's EncapsulateDerand. [encapsulate] calls this with
     * fresh random bytes; the known-answer tests call it with the published ones.
     */
    internal fun encapsulateDerand(publicKey: ByteArray, eseed: ByteArray): Pair<ByteArray, ByteArray> {
        require(publicKey.size == PUBLIC_KEY_SIZE) { "X-Wing public key must be $PUBLIC_KEY_SIZE bytes" }
        require(eseed.size == ESEED_SIZE) { "X-Wing eseed must be $ESEED_SIZE bytes" }
        val pkM = publicKey.copyOfRange(0, ML_KEM_PUBLIC_KEY_SIZE)
        val pkX = publicKey.copyOfRange(ML_KEM_PUBLIC_KEY_SIZE, PUBLIC_KEY_SIZE)

        // Classical half: ephemeral X25519.
        val eph = eseed.copyOfRange(32, 64)
        val ctX = Primitives.x25519Public(eph)
        val ssX = try { Primitives.x25519(eph, pkX) } finally { eph.fill(0) }

        // Post-quantum half: ML-KEM-768, through the public API so FIPS 203's encapsulation-key
        // checks still run. Its one 32-byte random draw is served from eseed.
        val m = OneDraw(eseed.copyOfRange(0, 32))
        val pq = try {
            MLKEMGenerator(m).generateEncapsulated(MLKEMPublicKeyParameters(PARAMS, pkM))
        } finally {
            m.erase()
        }
        check(m.used) { "ML-KEM did not draw its message" }

        val ss = combine(pq.secret, ssX, ctX, pkX)
        ssX.fill(0)
        return ss to (pq.encapsulation + ctX)
    }

    fun decapsulate(keys: Keys, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "X-Wing ciphertext must be $CIPHERTEXT_SIZE bytes" }
        val ctM = ciphertext.copyOfRange(0, ML_KEM_CIPHERTEXT_SIZE)
        val ctX = ciphertext.copyOfRange(ML_KEM_CIPHERTEXT_SIZE, CIPHERTEXT_SIZE)
        val ssM = MLKEMExtractor(keys.mlKem).extractSecret(ctM)
        val ssX = keys.x25519(ctX)
        return combine(ssM, ssX, ctX, keys.xPublic).also { ssM.fill(0); ssX.fill(0) }
    }

    /** Hands out exactly one 32-byte draw, then refuses: randomness can't be silently reused. */
    private class OneDraw(private val bytes: ByteArray) : java.security.SecureRandom() {
        var used = false
            private set

        override fun nextBytes(out: ByteArray) {
            check(!used && out.size == bytes.size) { "unexpected random draw" }
            bytes.copyInto(out)
            used = true
        }

        fun erase() = bytes.fill(0)
    }

    /** SHA3-256(ss_M || ss_X || ct_X || pk_X || label): binds both secrets and the classical transcript. */
    private fun combine(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray) =
        Primitives.sha3_256(ssM, ssX, ctX, pkX, LABEL)
}
