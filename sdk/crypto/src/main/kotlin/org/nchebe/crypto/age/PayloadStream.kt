package org.nchebe.crypto.age

import java.io.FilterOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream

/**
 * age's STREAM payload: 64 KiB chunks, each sealed with ChaCha20-Poly1305 under a nonce of an
 * 11-byte big-endian counter plus a last-chunk flag. Reordering, dropping, truncating or
 * extending chunks all fail authentication. Memory stays flat: a 1 GB video seals with the
 * same 64 KiB buffer as a short note.
 */
internal object PayloadStream {
    const val CHUNK = 64 * 1024
    const val TAG = 16
    const val NONCE_SIZE = 16

    fun payloadKey(fileKey: ByteArray, nonce: ByteArray) = Primitives.hkdf(nonce, fileKey, "payload", 32)

    fun chunkNonce(index: Long, last: Boolean): ByteArray {
        val n = ByteArray(12)
        for (i in 0 until 8) n[3 + i] = (index ushr (8 * (7 - i))).toByte()
        if (last) n[11] = 1 // only the true final chunk carries the flag
        return n
    }
}

/** Encrypting side. Closing it writes the final chunk and closes the underlying stream. */
internal class PayloadWriter(out: OutputStream, private val key: ByteArray) : FilterOutputStream(out) {
    private val buf = ByteArray(PayloadStream.CHUNK)
    private var len = 0
    private var index = 0L
    private var closed = false

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, n: Int) {
        if (closed) throw IOException("stream closed")
        var o = off
        var rem = n
        while (rem > 0) {
            // Flush a full buffer only when more data arrives, so the real last chunk is the
            // one that gets the flag (a non-empty payload never ends in an empty chunk).
            if (len == buf.size) flushChunk(last = false)
            val take = minOf(rem, buf.size - len)
            System.arraycopy(b, o, buf, len, take)
            len += take; o += take; rem -= take
        }
    }

    private fun flushChunk(last: Boolean) {
        val sealed = Primitives.chachaSeal(key, PayloadStream.chunkNonce(index, last), buf, 0, len)
        out.write(sealed)
        index++
        len = 0
    }

    override fun flush() = out.flush()

    override fun close() {
        if (closed) return
        closed = true
        try {
            flushChunk(last = true)
            out.flush()
        } finally {
            buf.fill(0)
            key.fill(0)
            out.close()
        }
    }
}

/** Decrypting side. Throws [AgeException] (TAMPERED) on any authentication or framing failure. */
internal class PayloadReader(input: InputStream, private val key: ByteArray) : InputStream() {
    private val src = PushbackInputStream(input, 1)
    private val enc = ByteArray(PayloadStream.CHUNK + PayloadStream.TAG)
    private var plain: ByteArray = ByteArray(0)
    private var pos = 0
    private var index = 0L
    private var done = false

    private fun readFully(): Int {
        var n = 0
        while (n < enc.size) {
            val r = src.read(enc, n, enc.size - n)
            if (r < 0) break
            n += r
        }
        return n
    }

    /** An error found after a chunk was authenticated: raised on the next read, as age does. */
    private var deferred: AgeException? = null

    private fun nextChunk(): Boolean {
        deferred?.let { throw it }
        if (done) return false
        val n = readFully()
        if (n < PayloadStream.TAG) throw tampered("truncated payload")
        val endsHere = if (n < enc.size) {
            true
        } else {
            val peek = src.read()
            if (peek == -1) true else { src.unread(peek); false }
        }
        var p = Primitives.chachaOpen(key, PayloadStream.chunkNonce(index, endsHere), enc, 0, n)
        if (p == null && n == enc.size) {
            // A full chunk whose final flag disagrees with where the data ends. If it
            // authenticates with the other flag, its plaintext is genuine: release it, then fail
            // on the next read (trailing data after a final chunk, or a missing final chunk).
            p = Primitives.chachaOpen(key, PayloadStream.chunkNonce(index, !endsHere), enc, 0, n)
                ?: throw tampered("payload chunk failed authentication")
            deferred = tampered(if (endsHere) "missing final chunk" else "trailing data after final chunk")
        } else if (p == null) {
            throw tampered("payload chunk failed authentication")
        } else if (endsHere) {
            if (p.isEmpty() && index > 0) throw tampered("empty final chunk")
            done = true
        }
        index++
        plain = p
        pos = 0
        return true
    }

    override fun read(): Int {
        val one = ByteArray(1)
        return if (read(one, 0, 1) == -1) -1 else one[0].toInt() and 0xff
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos >= plain.size) {
            if (!nextChunk()) return -1
        }
        val take = minOf(len, plain.size - pos)
        System.arraycopy(plain, pos, b, off, take)
        pos += take
        return take
    }

    override fun close() {
        key.fill(0)
        src.close()
    }

    private fun tampered(msg: String) = AgeException(AgeException.Kind.TAMPERED, msg)
}
