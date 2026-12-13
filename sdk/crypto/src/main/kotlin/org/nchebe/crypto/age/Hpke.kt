package org.nchebe.crypto.age

/**
 * RFC 9180 HPKE, base mode, single-shot, with exactly the suite age's `mlkem768x25519`
 * recipient uses: KEM X-Wing (0x647a), KDF HKDF-SHA256 (0x0001), AEAD ChaCha20-Poly1305 (0x0003).
 *
 * X-Wing's 32-byte shared secret is used directly as the HPKE KEM shared secret.
 */
internal object Hpke {
    private const val KEM_XWING = 0x647a
    private const val KDF_HKDF_SHA256 = 0x0001
    private const val AEAD_CHACHA20POLY1305 = 0x0003
    private const val MODE_BASE: Byte = 0

    private val VERSION = "HPKE-v1".toByteArray(Charsets.US_ASCII)
    private val SUITE_ID = "HPKE".toByteArray(Charsets.US_ASCII) +
        Primitives.i2osp(KEM_XWING, 2) + Primitives.i2osp(KDF_HKDF_SHA256, 2) + Primitives.i2osp(AEAD_CHACHA20POLY1305, 2)
    private val EMPTY = ByteArray(0)

    private fun labeledExtract(salt: ByteArray, label: String, ikm: ByteArray) =
        Primitives.hkdfExtract(salt, VERSION + SUITE_ID + label.toByteArray(Charsets.US_ASCII) + ikm)

    private fun labeledExpand(prk: ByteArray, label: String, info: ByteArray, length: Int) =
        Primitives.hkdfExpand(
            prk,
            Primitives.i2osp(length, 2) + VERSION + SUITE_ID + label.toByteArray(Charsets.US_ASCII) + info,
            length,
        )

    /** Returns (key, baseNonce). */
    private fun keySchedule(sharedSecret: ByteArray, info: ByteArray): Pair<ByteArray, ByteArray> {
        val pskIdHash = labeledExtract(EMPTY, "psk_id_hash", EMPTY)
        val infoHash = labeledExtract(EMPTY, "info_hash", info)
        val context = byteArrayOf(MODE_BASE) + pskIdHash + infoHash
        val secret = labeledExtract(sharedSecret, "secret", EMPTY)
        return labeledExpand(secret, "key", context, 32) to labeledExpand(secret, "base_nonce", context, 12)
    }

    /** Sender side: seal one message (sequence number 0, empty AAD). */
    fun seal(sharedSecret: ByteArray, info: ByteArray, plaintext: ByteArray): ByteArray {
        val (key, nonce) = keySchedule(sharedSecret, info)
        return Primitives.chachaSeal(key, nonce, plaintext).also { key.fill(0) }
    }

    /** Recipient side. Returns null when the ciphertext does not authenticate. */
    fun open(sharedSecret: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? {
        val (key, nonce) = keySchedule(sharedSecret, info)
        return Primitives.chachaOpen(key, nonce, ciphertext).also { key.fill(0) }
    }
}
