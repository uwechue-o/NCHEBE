package org.nchebe.crypto

/** Reads the published test vectors under src/test/resources/vectors. */
object Vectors {
    fun bytes(path: String): ByteArray =
        checkNotNull(Vectors::class.java.getResourceAsStream("/vectors/$path")) { "missing test vector $path" }.use { it.readBytes() }

    fun text(path: String) = String(bytes(path), Charsets.UTF_8)

    fun list(dir: String): List<String> =
        checkNotNull(Vectors::class.java.getResource("/vectors/$dir")) { "missing $dir" }
            .let { java.io.File(it.toURI()).list()!!.sorted() }

    fun hex(s: String): ByteArray {
        val t = s.trim()
        require(t.length % 2 == 0) { "odd hex length" }
        return ByteArray(t.length / 2) { t.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}
