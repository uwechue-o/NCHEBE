package org.nchebe.crypto.age

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Base64

/** One recipient block in an age header: `-> type arg…` followed by a base64 body. */
class Stanza(val type: String, val args: List<String>, val body: ByteArray) {
    init {
        require(isValidArg(type)) { "invalid stanza type" }
        args.forEach { require(isValidArg(it)) { "invalid stanza argument" } }
    }

    internal companion object {
        fun isValidArg(s: String) = s.isNotEmpty() && s.all { it.code in 33..126 }
    }
}

/**
 * The age v1 header. Its first line is plain text, and each stanza names its lock method in
 * plain text too: [stanzas]' types can be read without any key, which is what the readiness
 * view and the archive register rely on.
 */
class Header(val stanzas: List<Stanza>, val mac: ByteArray) {

    companion object {
        const val VERSION_LINE = "age-encryption.org/v1"
        private const val COLUMNS = 64
        private const val BYTES_PER_LINE = COLUMNS / 4 * 3
        private const val MAX_LINE = 1 shl 14
        private const val MAX_STANZAS = 1024

        private val b64Enc = Base64.getEncoder().withoutPadding()
        private val b64Dec = Base64.getDecoder()

        /** Strict, canonical, unpadded standard base64, as age requires. */
        fun decodeB64(s: String): ByteArray {
            if (s.contains('=') || s.contains('\r') || s.contains('\n')) throw malformed("non-canonical base64")
            val out = try { b64Dec.decode(s) } catch (e: IllegalArgumentException) { throw malformed("invalid base64", e) }
            if (b64Enc.encodeToString(out) != s) throw malformed("non-canonical base64")
            return out
        }

        fun encodeB64(b: ByteArray): String = b64Enc.encodeToString(b)

        /** Serializes the header up to and including `---`, which is the HMAC input. */
        fun marshalWithoutMac(stanzas: List<Stanza>): ByteArray {
            val sb = StringBuilder()
            sb.append(VERSION_LINE).append('\n')
            for (s in stanzas) {
                sb.append("-> ").append(s.type)
                for (a in s.args) sb.append(' ').append(a)
                sb.append('\n')
                // Body: 64-column lines; the final line is always shorter than 64 (possibly empty).
                val enc = encodeB64(s.body)
                var i = 0
                while (enc.length - i >= COLUMNS) {
                    sb.append(enc, i, i + COLUMNS).append('\n')
                    i += COLUMNS
                }
                sb.append(enc, i, enc.length).append('\n')
            }
            sb.append("---")
            return sb.toString().toByteArray(Charsets.US_ASCII)
        }

        fun computeMac(fileKey: ByteArray, headerWithoutMac: ByteArray): ByteArray {
            val hmacKey = Primitives.hkdf(ByteArray(0), fileKey, "header", 32)
            return Primitives.hmacSha256(hmacKey, headerWithoutMac).also { hmacKey.fill(0) }
        }

        fun encode(stanzas: List<Stanza>, fileKey: ByteArray): ByteArray {
            val body = marshalWithoutMac(stanzas)
            val mac = computeMac(fileKey, body)
            return body + " ${encodeB64(mac)}\n".toByteArray(Charsets.US_ASCII)
        }

        /**
         * Parses a binary header, consuming exactly its bytes from [input] (which must not
         * over-read: pass a stream that reads one byte at a time or a buffered one shared with
         * the payload reader). Returns the header and the exact bytes covered by the MAC.
         */
        fun parse(input: InputStream): Pair<Header, ByteArray> {
            val covered = ByteArrayOutputStream()
            fun line(): String {
                val buf = ByteArrayOutputStream()
                while (true) {
                    val b = input.read()
                    if (b == -1) throw malformed("unexpected end of header")
                    if (b == '\n'.code) break
                    if (buf.size() >= MAX_LINE) throw malformed("header line too long")
                    buf.write(b)
                }
                val bytes = buf.toByteArray()
                for (b in bytes) if (b.toInt() !in 32..126) throw malformed("non-printable byte in header")
                return String(bytes, Charsets.US_ASCII)
            }

            var l = line()
            if (l != VERSION_LINE) throw malformed("not an age v1 file")
            covered.write("$l\n".toByteArray(Charsets.US_ASCII))

            val stanzas = ArrayList<Stanza>()
            l = line()
            while (true) {
                if (l.startsWith("--- ")) {
                    covered.write("---".toByteArray(Charsets.US_ASCII))
                    val mac = decodeB64(l.substring(4))
                    if (mac.size != 32) throw malformed("bad header MAC length")
                    if (stanzas.isEmpty()) throw malformed("no recipients")
                    return Header(stanzas, mac) to covered.toByteArray()
                }
                if (!l.startsWith("-> ")) throw malformed("unexpected header line")
                covered.write("$l\n".toByteArray(Charsets.US_ASCII))
                val parts = l.substring(3).split(' ')
                if (parts.any { !Stanza.isValidArg(it) }) throw malformed("invalid stanza argument")
                val body = StringBuilder()
                while (true) {
                    val bl = line()
                    covered.write("$bl\n".toByteArray(Charsets.US_ASCII))
                    if (bl.length > COLUMNS) throw malformed("stanza body line too long")
                    body.append(bl)
                    if (bl.length < COLUMNS) break
                }
                if (stanzas.size >= MAX_STANZAS) throw malformed("too many stanzas")
                stanzas += Stanza(parts[0], parts.drop(1), decodeB64(body.toString()))
                l = line()
            }
        }

        private fun malformed(msg: String, cause: Throwable? = null) =
            AgeException(AgeException.Kind.MALFORMED, msg, cause)
    }
}
