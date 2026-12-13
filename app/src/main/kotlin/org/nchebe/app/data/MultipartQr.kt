package org.nchebe.app.data

/**
 * Post-quantum keys don't fit in one QR code: a member card (age1pq recipient + ECDSA and
 * ML-DSA-65 public keys) is about 5.5 KB of text, and one QR code holds under 3 KB. So cards,
 * shares and roster changes travel as a short loop of QR frames, shown one after another and
 * reassembled on the scanning phone, in person, never through a server.
 *
 * Frame format: `NQR1:<index>/<count>:<sha256-prefix>:<chunk>`. The hash prefix ties frames of
 * one message together and catches a frame from a different message.
 */
object MultipartQr {
    const val FRAME_CHARS = 1000
    private const val PREFIX = "NQR1:"

    fun split(message: String, frameChars: Int = FRAME_CHARS): List<String> {
        val id = digest(message)
        val chunks = message.chunked(frameChars).ifEmpty { listOf("") }
        return chunks.mapIndexed { i, c -> "$PREFIX${i + 1}/${chunks.size}:$id:$c" }
    }

    private fun digest(s: String): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).take(6).joinToString("") { "%02x".format(it) }

    /** Collects scanned frames in any order, ignoring duplicates. */
    class Assembler {
        private var id: String? = null
        private var count = 0
        private val parts = HashMap<Int, String>()

        val progress: Pair<Int, Int> get() = parts.size to count

        /** Returns the whole message once every frame has arrived, else null. */
        fun add(frame: String): String? {
            require(frame.startsWith(PREFIX)) { "not an Nchebe QR frame" }
            val rest = frame.removePrefix(PREFIX)
            val (pos, fid, chunk) = rest.split(':', limit = 3).also { require(it.size == 3) { "malformed frame" } }
            val (i, n) = pos.split('/').map { it.toInt() }
            require(n in 1..500 && i in 1..n) { "malformed frame index" }
            if (id == null) { id = fid; count = n }
            require(fid == id && n == count) { "frame belongs to a different code" }
            parts[i] = chunk
            if (parts.size < count) return null
            val message = (1..count).joinToString("") { parts.getValue(it) }
            require(digest(message) == id) { "reassembled message is corrupt" }
            return message
        }
    }
}
