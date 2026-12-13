package org.nchebe.crypto.age

/**
 * BIP-173 Bech32, as age uses it: the original checksum (not Bech32m) and no 90-character
 * limit, because a post-quantum `age1pq1…` recipient is about 1,960 characters long.
 */
object Bech32 {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private val GENERATOR = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    private fun polymod(values: IntArray): Int {
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) if ((top ushr i) and 1 == 1) chk = chk xor GENERATOR[i]
        }
        return chk
    }

    private fun hrpExpand(hrp: String): IntArray {
        val out = IntArray(hrp.length * 2 + 1)
        hrp.forEachIndexed { i, c ->
            out[i] = c.code ushr 5
            out[i + hrp.length + 1] = c.code and 31
        }
        return out
    }

    private fun convertBits(data: ByteArray, from: Int, to: Int, pad: Boolean): ByteArray {
        var acc = 0
        var bits = 0
        val out = java.io.ByteArrayOutputStream(data.size * from / to + 1)
        val maxV = (1 shl to) - 1
        for (b in data) {
            val v = b.toInt() and 0xff
            require(v ushr from == 0) { "invalid data range" }
            acc = (acc shl from) or v
            bits += from
            while (bits >= to) {
                bits -= to
                out.write((acc ushr bits) and maxV)
            }
        }
        if (pad) {
            if (bits > 0) out.write((acc shl (to - bits)) and maxV)
        } else {
            require(bits < from) { "illegal zero padding" }
            require((acc shl (to - bits)) and maxV == 0) { "non-zero padding" }
        }
        return out.toByteArray()
    }

    /** Encodes lower-case. age identities are conventionally upper-cased by the caller. */
    fun encode(hrp: String, data: ByteArray): String {
        val h = hrp.lowercase()
        val values = convertBits(data, 8, 5, true)
        val v = IntArray(values.size) { values[it].toInt() }
        val chkInput = hrpExpand(h) + v + IntArray(6)
        val mod = polymod(chkInput) xor 1
        val sb = StringBuilder(h.length + 1 + v.size + 6)
        sb.append(h).append('1')
        for (x in v) sb.append(CHARSET[x])
        for (i in 0 until 6) sb.append(CHARSET[(mod ushr (5 * (5 - i))) and 31])
        return sb.toString()
    }

    /** Returns the human-readable part (lower-cased) and the decoded bytes. */
    fun decode(s: String): Pair<String, ByteArray> {
        require(s.lowercase() == s || s.uppercase() == s) { "mixed case" }
        val lower = s.lowercase()
        val pos = lower.lastIndexOf('1')
        require(pos >= 1 && pos + 7 <= lower.length) { "separator '1' at invalid position" }
        val hrp = lower.substring(0, pos)
        for (c in hrp) require(c.code in 33..126) { "invalid character in human-readable part" }
        val data = IntArray(lower.length - pos - 1) { i ->
            val idx = CHARSET.indexOf(lower[pos + 1 + i])
            require(idx >= 0) { "invalid character in data part" }
            idx
        }
        require(polymod(hrpExpand(hrp) + data) == 1) { "invalid checksum" }
        val payload = ByteArray(data.size - 6) { data[it].toByte() }
        return hrp to convertBits(payload, 5, 8, false)
    }
}
