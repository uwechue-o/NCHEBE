package org.nchebe.crypto.age

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * The public face of nchebe-crypto: standard age v1 files, readable and writable by the
 * reference `age` tool, AgePony and any other conforming implementation. No lock-in.
 *
 * Supported recipients: `mlkem768x25519` (post-quantum hybrid, the default) and `X25519`
 * (classical, so older files can be read and renewed). Not supported: scrypt passphrases,
 * SSH keys and plugins.
 */
object Age {
    const val FILE_KEY_SIZE = 16

    // ------------------------------------------------------------------ sealing

    /**
     * Returns a stream that seals everything written to it for [recipients]. Closing it
     * finishes the file and closes [out]. Memory use is constant for any file size.
     */
    fun encryptingStream(out: OutputStream, recipients: List<Recipient>): OutputStream {
        val fileKey = Primitives.randomBytes(FILE_KEY_SIZE)
        try {
            out.write(Header.encode(wrapAll(fileKey, recipients), fileKey))
            val nonce = Primitives.randomBytes(PayloadStream.NONCE_SIZE)
            out.write(nonce)
            return PayloadWriter(out, PayloadStream.payloadKey(fileKey, nonce))
        } finally {
            fileKey.fill(0)
        }
    }

    fun encrypt(plaintext: ByteArray, recipients: List<Recipient>, armor: Boolean = false): ByteArray {
        val bos = ByteArrayOutputStream(plaintext.size + 2048 * recipients.size)
        encryptingStream(bos, recipients).use { it.write(plaintext) }
        return if (armor) Armor.encode(bos.toByteArray()).toByteArray(Charsets.US_ASCII) else bos.toByteArray()
    }

    private fun wrapAll(fileKey: ByteArray, recipients: List<Recipient>): List<Stanza> {
        if (recipients.isEmpty()) throw IllegalArgumentException("no recipients")
        val labels = recipients.first().labels
        if (recipients.any { it.labels != labels }) {
            throw AgeException(
                AgeException.Kind.INCOMPATIBLE_RECIPIENTS,
                "post-quantum and classical recipients can't be mixed: a classical recipient would undo the file's quantum resistance",
            )
        }
        return recipients.flatMap { it.wrap(fileKey) }
    }

    // ------------------------------------------------------------------ opening

    /**
     * Returns a stream of the plaintext. Header problems are thrown immediately; payload
     * tampering is thrown from read() as soon as the bad chunk is reached, so callers that
     * write to disk must treat output as untrusted until the stream reaches EOF cleanly.
     */
    fun decryptingStream(input: InputStream, identities: List<Identity>): InputStream {
        val src = dearmor(input)
        val (header, covered) = Header.parse(src)
        val fileKey = unwrapFileKey(header, covered, identities)
        try {
            val nonce = ByteArray(PayloadStream.NONCE_SIZE)
            var n = 0
            while (n < nonce.size) {
                val r = src.read(nonce, n, nonce.size - n)
                if (r < 0) throw AgeException(AgeException.Kind.MALFORMED, "missing payload nonce")
                n += r
            }
            return PayloadReader(src, PayloadStream.payloadKey(fileKey, nonce))
        } finally {
            fileKey.fill(0)
        }
    }

    fun decrypt(ciphertext: ByteArray, identities: List<Identity>): ByteArray =
        decryptingStream(ByteArrayInputStream(ciphertext), identities).use { it.readBytes() }

    internal fun unwrapFileKey(header: Header, covered: ByteArray, identities: List<Identity>): ByteArray {
        if (header.stanzas.any { it.type == "scrypt" }) {
            throw AgeException(AgeException.Kind.UNSUPPORTED, "passphrase-encrypted files are not supported")
        }
        for (stanza in header.stanzas) {
            for (id in identities) {
                val fk = id.unwrap(stanza) ?: continue
                if (fk.size != FILE_KEY_SIZE) throw AgeException(AgeException.Kind.MALFORMED, "invalid file key size")
                val expected = Header.computeMac(fk, covered)
                if (!Primitives.constantTimeEquals(expected, header.mac)) {
                    fk.fill(0)
                    throw AgeException(AgeException.Kind.TAMPERED, "header MAC mismatch")
                }
                return fk
            }
        }
        throw AgeException(AgeException.Kind.NO_MATCH, "no identity matched any recipient")
    }

    /** Transparently removes ASCII armor if present. Always returns a buffered stream. */
    private fun dearmor(input: InputStream): BufferedInputStream {
        val b = if (input is BufferedInputStream) input else BufferedInputStream(input, 64 * 1024)
        b.mark(128)
        val prefix = ByteArray(64)
        var n = 0
        while (n < prefix.size) {
            val r = b.read(prefix, n, prefix.size - n)
            if (r < 0) break
            n += r
        }
        b.reset()
        if (!Armor.isArmored(prefix.copyOf(n))) return b
        val text = String(b.readBytes(), Charsets.US_ASCII)
        return BufferedInputStream(ByteArrayInputStream(Armor.decode(text)))
    }

    // ------------------------------------------------------------------ inspecting (no keys)

    /**
     * Reads a file's lock methods and recipient count from the plain-text header, without any
     * key and without decrypting anything. Basis of the readiness view and archive register.
     * Note: the header MAC can't be checked without the file key, so treat the result as a
     * claim about the file, not proof.
     */
    fun inspect(input: InputStream): HeaderInfo {
        val src = dearmor(input)
        val (header, covered) = Header.parse(src)
        return HeaderInfo(
            stanzaTypes = header.stanzas.map { it.type },
            headerSize = covered.size + 1 + 43 + 1,
        )
    }

    fun inspect(bytes: ByteArray): HeaderInfo = inspect(ByteArrayInputStream(bytes))

    // ------------------------------------------------------------------ renewal

    /**
     * Header-only renewal: re-wraps the same file key for [newRecipients] and copies the
     * payload unchanged. About 1.2 KB of work per person for any file size.
     *
     * Use only for routine key replacement where no untrusted party ever held the file key.
     * When a member leaves or a key is compromised, use full re-encryption instead
     * ([reencrypt]): the departed party may still know the old file key.
     */
    fun rewrapHeader(input: InputStream, identities: List<Identity>, newRecipients: List<Recipient>, out: OutputStream) {
        val src = dearmor(input)
        val (header, covered) = Header.parse(src)
        val fileKey = unwrapFileKey(header, covered, identities)
        try {
            out.write(Header.encode(wrapAll(fileKey, newRecipients), fileKey))
        } finally {
            fileKey.fill(0)
        }
        src.copyTo(out) // nonce + STREAM chunks: unchanged, still bound to the same file key
        out.flush()
    }

    /** Full renewal: decrypts and re-seals under a fresh file key. Streams in constant memory. */
    fun reencrypt(input: InputStream, identities: List<Identity>, newRecipients: List<Recipient>, out: OutputStream) {
        decryptingStream(input, identities).use { plain ->
            encryptingStream(out, newRecipients).use { sealed -> plain.copyTo(sealed) }
        }
    }

    // ------------------------------------------------------------------ parsing keys

    fun parseRecipient(s: String): Recipient {
        val t = s.trim()
        return when {
            t.startsWith("age1pq1", ignoreCase = true) -> HybridRecipient.parse(t)
            t.startsWith("age1", ignoreCase = true) -> X25519Recipient.parse(t)
            else -> throw IllegalArgumentException("unsupported recipient type")
        }
    }

    fun parseIdentity(s: String): Identity {
        val t = s.trim()
        return when {
            t.startsWith("AGE-SECRET-KEY-PQ-1", ignoreCase = true) -> HybridIdentity.parse(t)
            t.startsWith("AGE-SECRET-KEY-1", ignoreCase = true) -> X25519Identity.parse(t)
            else -> throw IllegalArgumentException("unsupported identity type")
        }
    }
}

/** What a header reveals without any key. */
data class HeaderInfo(val stanzaTypes: List<String>, val headerSize: Int) {
    val recipientCount get() = stanzaTypes.size
    val lockMethods: Set<String> get() = stanzaTypes.toSet()

    /** True only if every recipient uses the post-quantum hybrid. */
    val isPostQuantum get() = stanzaTypes.isNotEmpty() && stanzaTypes.all { it == HybridRecipient.TYPE }
}
