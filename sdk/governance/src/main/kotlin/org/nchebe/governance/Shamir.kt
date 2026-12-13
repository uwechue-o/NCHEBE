package org.nchebe.governance

import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter
import java.security.SecureRandom
import java.util.Base64

/**
 * Shamir secret sharing over GF(256) (AES polynomial x^8+x^4+x^3+x+1). Any [threshold] shares
 * rebuild the secret; fewer reveal nothing about it, to a classical or a quantum attacker:
 * the security is information-theoretic, not computational.
 *
 * Field arithmetic is branch-free and table-free, so timing does not depend on secret bytes.
 */
object Shamir {
    private val random = SecureRandom()

    /** A share. [setId] ties shares of the same split together so mismatches are caught early. */
    class Share(val setId: ByteArray, val threshold: Int, val x: Int, val y: ByteArray) {
        init { require(x in 1..255 && threshold in 2..255) }

        /** Text form for a QR code moved between phones in person, never through a server. */
        fun encode(): String {
            val w = CanonicalWriter("nchebe-share", 1).bytes(setId).int(threshold).int(x).bytes(y)
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(w.toByteArray())
        }

        fun destroy() = y.fill(0)

        companion object {
            const val PREFIX = "nchebe-share1:"
            fun decode(s: String): Share {
                require(s.startsWith(PREFIX)) { "not an Nchebe recovery share" }
                val r = CanonicalReader(Base64.getUrlDecoder().decode(s.removePrefix(PREFIX)), "nchebe-share", 1)
                return Share(r.bytes(), r.int(), r.int(), r.bytes()).also { r.end() }
            }
        }
    }

    fun split(secret: ByteArray, threshold: Int = 2, shares: Int = 3): List<Share> {
        require(threshold in 2..shares && shares <= 255) { "need 2 <= threshold <= shares <= 255" }
        val setId = ByteArray(8).also(random::nextBytes)
        // For each byte: f(x) = secret + c1*x + ... + c(k-1)*x^(k-1), with random coefficients.
        val coeffs = Array(threshold - 1) { ByteArray(secret.size).also(random::nextBytes) }
        val out = (1..shares).map { x ->
            Share(setId, threshold, x, ByteArray(secret.size) { i ->
                var acc = 0
                for (c in coeffs.indices.reversed()) acc = mul(acc xor (coeffs[c][i].toInt() and 0xff), x)
                (acc xor (secret[i].toInt() and 0xff)).toByte()
            })
        }
        coeffs.forEach { it.fill(0) }
        return out
    }

    /** Lagrange interpolation at x = 0. Addition in GF(256) is XOR. */
    fun combine(shares: List<Share>): ByteArray {
        require(shares.isNotEmpty())
        val k = shares.first().threshold
        require(shares.all { it.setId.contentEquals(shares.first().setId) }) { "shares come from different splits" }
        val use = shares.distinctBy { it.x }
        require(use.size >= k) { "need $k different shares, got ${use.size}" }
        val pts = use.take(k)
        val len = pts.first().y.size
        require(pts.all { it.y.size == len }) { "share lengths differ" }
        val out = ByteArray(len)
        for (j in pts.indices) {
            var basis = 1
            for (m in pts.indices) if (m != j) {
                basis = mul(basis, div(pts[m].x, pts[m].x xor pts[j].x))
            }
            for (i in 0 until len) out[i] = (out[i].toInt() xor mul(pts[j].y[i].toInt() and 0xff, basis)).toByte()
        }
        return out
    }

    internal fun mul(a0: Int, b0: Int): Int {
        var a = a0; var b = b0; var p = 0
        repeat(8) {
            p = p xor (a and -(b and 1))
            val hi = -((a ushr 7) and 1)
            a = ((a shl 1) xor (0x1b and hi)) and 0xff
            b = b ushr 1
        }
        return p
    }

    /** a^254 = a^-1 in GF(256). */
    private fun inv(a: Int): Int {
        require(a != 0)
        var r = 1; var base = a; var e = 254
        while (e > 0) {
            if (e and 1 == 1) r = mul(r, base)
            base = mul(base, base); e = e ushr 1
        }
        return r
    }

    private fun div(a: Int, b: Int) = mul(a, inv(b))
}
