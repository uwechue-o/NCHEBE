package org.nchebe.crypto.sign

/** A classical and a post-quantum public key that together identify one signer. */
data class HybridPublicKey(val classical: PublicKeyRef, val postQuantum: PublicKeyRef) {
    init {
        require(!classical.algorithm.postQuantum) { "classical half must be a classical algorithm" }
        require(postQuantum.algorithm.postQuantum) { "post-quantum half must be a post-quantum algorithm" }
    }
}

class HybridSignature(val classical: ByteArray, val postQuantum: ByteArray)

/**
 * Signs the same bytes with both halves, after a domain-separation prefix so a signature made
 * for one purpose (a roster change) can never be replayed as another (a manifest).
 *
 * Answers "trust now, forge later": forging needs breaking ECDSA *and* ML-DSA.
 */
class HybridSigner(val classical: MessageSigner, val postQuantum: MessageSigner) {
    init {
        require(!classical.algorithm.postQuantum && postQuantum.algorithm.postQuantum) { "need one classical and one post-quantum signer" }
    }

    val publicKey = HybridPublicKey(classical.publicKey, postQuantum.publicKey)

    /** Hardware-backed only if both halves are. Shown honestly in the UI. */
    val hardwareBacked get() = classical.hardwareBacked && postQuantum.hardwareBacked

    fun sign(domain: String, message: ByteArray): HybridSignature {
        val tbs = HybridVerifier.toBeSigned(domain, message)
        return HybridSignature(classical.sign(tbs), postQuantum.sign(tbs))
    }
}

object HybridVerifier {
    internal fun toBeSigned(domain: String, message: ByteArray): ByteArray {
        val d = "nchebe/v1/$domain".toByteArray(Charsets.UTF_8)
        require(d.size < 256)
        return byteArrayOf(d.size.toByte()) + d + message
    }

    /**
     * AND, never OR: accepting either half alone would let an attacker strip the post-quantum
     * signature and forge the classical one.
     */
    fun verify(domain: String, message: ByteArray, key: HybridPublicKey, sig: HybridSignature): Boolean {
        val tbs = toBeSigned(domain, message)
        val okClassical = SignatureVerifier.verify(key.classical, tbs, sig.classical)
        val okPostQuantum = SignatureVerifier.verify(key.postQuantum, tbs, sig.postQuantum)
        return okClassical and okPostQuantum
    }
}
