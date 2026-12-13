package org.nchebe.crypto.encoding

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException

/**
 * A tiny deterministic binary encoding for everything Nchebe signs or hashes (roster changes,
 * manifests, register entries). JSON is not canonical, and signatures need the exact same bytes
 * on every phone. Every field is written in a fixed order; byte strings and lists are
 * length-prefixed, so no two different records encode to the same bytes.
 *
 * The first bytes are always a magic string and a version, so the format itself can evolve.
 */
class CanonicalWriter(magic: String, version: Int) {
    private val bos = ByteArrayOutputStream()
    private val out = DataOutputStream(bos)

    init {
        string(magic)
        int(version)
    }

    fun int(v: Int) = apply { out.writeInt(v) }
    fun long(v: Long) = apply { out.writeLong(v) }
    fun bool(v: Boolean) = apply { out.writeByte(if (v) 1 else 0) }
    fun bytes(v: ByteArray) = apply { out.writeInt(v.size); out.write(v) }
    fun string(v: String) = bytes(v.toByteArray(Charsets.UTF_8))
    fun <T> list(items: List<T>, each: CanonicalWriter.(T) -> Unit) = apply {
        out.writeInt(items.size)
        items.forEach { each(it) }
    }
    fun <T : Any> optional(v: T?, each: CanonicalWriter.(T) -> Unit) = apply {
        bool(v != null)
        if (v != null) each(v)
    }

    fun toByteArray(): ByteArray = bos.toByteArray()
}

class CanonicalReader(data: ByteArray, magic: String, private val maxVersion: Int) {
    private val inp = DataInputStream(data.inputStream())
    val version: Int

    init {
        val m = string()
        require(m == magic) { "unexpected record type" }
        version = int()
        require(version in 1..maxVersion) { "unsupported record version $version" }
    }

    fun int(): Int = inp.readInt()
    fun long(): Long = inp.readLong()
    fun bool(): Boolean = when (inp.readByte().toInt()) {
        0 -> false
        1 -> true
        else -> throw IllegalArgumentException("invalid boolean")
    }
    fun bytes(): ByteArray {
        val n = inp.readInt()
        require(n in 0..(16 shl 20)) { "field too large" }
        return ByteArray(n).also { inp.readFully(it) }
    }
    fun string(): String = String(bytes(), Charsets.UTF_8)
    fun <T> list(each: CanonicalReader.() -> T): List<T> {
        val n = inp.readInt()
        require(n in 0..100_000) { "list too large" }
        return List(n) { each() }
    }
    fun <T> optional(each: CanonicalReader.() -> T): T? = if (bool()) each() else null

    /** Call after reading: rejects trailing bytes, so encodings stay unique. */
    fun end() {
        try {
            inp.readByte()
        } catch (_: EOFException) {
            return
        }
        throw IllegalArgumentException("trailing bytes")
    }
}
