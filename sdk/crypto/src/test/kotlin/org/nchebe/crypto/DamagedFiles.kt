package org.nchebe.crypto

import java.util.Random

/**
 * Deterministic corpus of damaged copies of a sealed file, shared by the Nchebe-only test and the
 * test against the reference `age` tool. Every copy differs from the original, so a correct reader
 * must refuse all of them.
 */
object DamagedFiles {
    const val COUNT = 1_200

    fun from(sealed: ByteArray, seed: Long = 1234): List<Pair<String, ByteArray>> {
        val rnd = Random(seed)
        val headerEnd = headerLength(sealed)
        val out = LinkedHashMap<String, ByteArray>()
        fun add(label: String, bytes: ByteArray) {
            if (!bytes.contentEquals(sealed)) out.putIfAbsent(label, bytes)
        }
        while (out.size < COUNT) {
            val kind = rnd.nextInt(8)
            val copy = sealed.copyOf()
            when (kind) {
                0 -> { // one bit flipped anywhere
                    val i = rnd.nextInt(copy.size); val b = rnd.nextInt(8)
                    copy[i] = (copy[i].toInt() xor (1 shl b)).toByte(); add("bit $i.$b", copy)
                }
                1 -> { // one bit flipped in the header
                    val i = rnd.nextInt(headerEnd); val b = rnd.nextInt(8)
                    copy[i] = (copy[i].toInt() xor (1 shl b)).toByte(); add("header-bit $i.$b", copy)
                }
                2 -> { // one byte replaced in the encrypted contents
                    val i = headerEnd + rnd.nextInt(copy.size - headerEnd)
                    copy[i] = rnd.nextInt(256).toByte(); add("payload-byte $i=${copy[i]}", copy)
                }
                3 -> { // truncated
                    val n = rnd.nextInt(copy.size); add("truncate $n", sealed.copyOf(n))
                }
                4 -> { // extra bytes appended
                    val extra = ByteArray(1 + rnd.nextInt(64)).also(rnd::nextBytes)
                    add("extend ${extra.size}.${extra.contentHashCode()}", sealed + extra)
                }
                5 -> { // a run of bytes zeroed
                    val i = rnd.nextInt(copy.size); val n = 1 + rnd.nextInt(32)
                    for (j in i until minOf(copy.size, i + n)) copy[j] = 0
                    add("zero $i+$n", copy)
                }
                6 -> { // two bytes swapped
                    val i = rnd.nextInt(copy.size); val j = rnd.nextInt(copy.size)
                    val t = copy[i]; copy[i] = copy[j]; copy[j] = t; add("swap $i,$j", copy)
                }
                else -> { // a byte deleted
                    val i = rnd.nextInt(copy.size)
                    add("delete $i", sealed.copyOfRange(0, i) + sealed.copyOfRange(i + 1, sealed.size))
                }
            }
        }
        return out.entries.map { it.key to it.value }
    }

    /** Bytes up to and including the "--- <mac>" line, plus the 16-byte nonce. */
    private fun headerLength(sealed: ByteArray): Int {
        val text = String(sealed, Charsets.ISO_8859_1)
        val mac = text.indexOf("\n--- ")
        val eol = text.indexOf('\n', mac + 1)
        return eol + 1 + 16
    }
}
