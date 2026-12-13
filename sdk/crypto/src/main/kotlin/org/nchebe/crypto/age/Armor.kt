package org.nchebe.crypto.age

import java.util.Base64

/** age's ASCII armor: PEM-style, standard padded base64, 64 columns. Useful for email and chat. */
object Armor {
    const val BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----"
    const val END = "-----END AGE ENCRYPTED FILE-----"
    private const val COLUMNS = 64

    /** [prefix] should be the first ~64 bytes of the file. */
    fun isArmored(prefix: ByteArray): Boolean =
        String(prefix, Charsets.US_ASCII).trimStart().startsWith(BEGIN)

    fun encode(binary: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(binary)
        val sb = StringBuilder(BEGIN).append('\n')
        var i = 0
        while (i < b64.length) {
            sb.append(b64, i, minOf(i + COLUMNS, b64.length)).append('\n')
            i += COLUMNS
        }
        return sb.append(END).append('\n').toString()
    }

    fun decode(text: String): ByteArray {
        val lines = text.trim().replace("\r\n", "\n").split('\n')
        if (lines.size < 2 || lines.first() != BEGIN || lines.last() != END) {
            throw AgeException(AgeException.Kind.MALFORMED, "invalid armor")
        }
        val body = lines.subList(1, lines.size - 1)
        body.forEachIndexed { i, l ->
            val isLast = i == body.lastIndex
            if (l.length > COLUMNS || (!isLast && l.length != COLUMNS) || l.isEmpty()) {
                throw AgeException(AgeException.Kind.MALFORMED, "invalid armor line length")
            }
        }
        val joined = body.joinToString("")
        val out = try {
            Base64.getDecoder().decode(joined)
        } catch (e: IllegalArgumentException) {
            throw AgeException(AgeException.Kind.MALFORMED, "invalid armor base64", e)
        }
        if (Base64.getEncoder().encodeToString(out) != joined) throw AgeException(AgeException.Kind.MALFORMED, "non-canonical armor")
        return out
    }
}
