package org.nchebe.crypto.age

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.security.SecureRandom

/**
 * Thin wrappers over Bouncy Castle's low-level primitives. Nothing here invents cryptography:
 * every function is a standard construction (RFC 5869 HKDF, RFC 7748 X25519, RFC 8439
 * ChaCha20-Poly1305, FIPS 202 SHA-3 / SHAKE).
 *
 * The low-level API is used on purpose, never a JCA provider: Android ships its own, stripped
 * "BC" provider, and registering a second one under the same name is fragile.
 */
internal object Primitives {
    val random: SecureRandom by lazy { SecureRandom() }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also(random::nextBytes)

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        for (p in parts) mac.update(p, 0, p.size)
        return ByteArray(32).also { mac.doFinal(it, 0) }
    }

    /** RFC 5869 HKDF-Extract. An absent salt is HashLen zero bytes. */
    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
        hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

    /** RFC 5869 HKDF-Expand. */
    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 0..255 * 32) { "HKDF output too long" }
        val out = ByteArray(length)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < length) {
            t = hmacSha256(prk, t, info, byteArrayOf(counter.toByte()))
            val take = minOf(t.size, length - pos)
            System.arraycopy(t, 0, out, pos, take)
            pos += take
            counter++
        }
        return out
    }

    fun hkdf(salt: ByteArray, ikm: ByteArray, info: String, length: Int): ByteArray =
        hkdfExpand(hkdfExtract(salt, ikm), info.toByteArray(Charsets.US_ASCII), length)

    fun sha256(vararg parts: ByteArray): ByteArray {
        val d = SHA256Digest()
        for (p in parts) d.update(p, 0, p.size)
        return ByteArray(32).also { d.doFinal(it, 0) }
    }

    fun sha3_256(vararg parts: ByteArray): ByteArray {
        val d = SHA3Digest(256)
        for (p in parts) d.update(p, 0, p.size)
        return ByteArray(32).also { d.doFinal(it, 0) }
    }

    fun shake256(input: ByteArray, outLength: Int): ByteArray {
        val d = SHAKEDigest(256)
        d.update(input, 0, input.size)
        return ByteArray(outLength).also { d.doFinal(it, 0, outLength) }
    }

    fun x25519Public(secret: ByteArray): ByteArray =
        ByteArray(32).also { X25519.scalarMultBase(secret, 0, it, 0) }

    /**
     * X25519 key agreement. Rejects an all-zero result (a low-order peer point), as the
     * reference age implementation does.
     */
    fun x25519(secret: ByteArray, peerPublic: ByteArray): ByteArray {
        require(peerPublic.size == 32) { "X25519 public key must be 32 bytes" }
        val out = ByteArray(32)
        if (!X25519.calculateAgreement(secret, 0, peerPublic, 0, out, 0)) {
            throw AgeException(AgeException.Kind.MALFORMED, "low-order X25519 point")
        }
        return out
    }

    fun chachaSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, off: Int = 0, len: Int = plaintext.size): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(true, AEADParameters(KeyParameter(key), 128, nonce))
        val out = ByteArray(c.getOutputSize(len))
        val n = c.processBytes(plaintext, off, len, out, 0)
        c.doFinal(out, n)
        return out
    }

    /** Returns null when the tag does not verify. */
    fun chachaOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, off: Int = 0, len: Int = ciphertext.size): ByteArray? {
        if (len < 16) return null
        val c = ChaCha20Poly1305()
        c.init(false, AEADParameters(KeyParameter(key), 128, nonce))
        val out = ByteArray(c.getOutputSize(len))
        return try {
            val n = c.processBytes(ciphertext, off, len, out, 0)
            c.doFinal(out, n)
            out
        } catch (_: org.bouncycastle.crypto.InvalidCipherTextException) {
            null
        }
    }

    /** Constant-time comparison. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean =
        org.bouncycastle.util.Arrays.constantTimeAreEqual(a, b)

    fun i2osp(value: Int, length: Int): ByteArray =
        ByteArray(length) { i -> (value ushr (8 * (length - 1 - i))).toByte() }
}
