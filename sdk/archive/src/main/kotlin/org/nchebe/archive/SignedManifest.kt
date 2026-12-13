package org.nchebe.archive

import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter
import org.nchebe.crypto.sign.HybridPublicKey
import org.nchebe.crypto.sign.HybridSignature
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.HybridVerifier
import java.io.InputStream
import java.security.MessageDigest

/**
 * A manifest for a kept file, signed with both ECDSA and ML-DSA. It answers "trust now, forge
 * later": a future attacker who breaks today's classical signatures still can't make a forged
 * record look genuine.
 *
 * Limit: a signature shows who signed and that nothing changed since. It can't prove that
 * the recorded events happened. This is a secondary deliverable, not a forensic platform.
 */
class SignedManifest(
    val sha256: ByteArray,
    val sha3_512: ByteArray,
    val size: Long,
    val displayName: String,
    val signerMemberId: String,
    val signedAt: Long,
    val note: String,
    val signature: HybridSignature,
) {
    fun body(): ByteArray = body(sha256, sha3_512, size, displayName, signerMemberId, signedAt, note)

    fun verify(signerKey: HybridPublicKey): Boolean = HybridVerifier.verify(DOMAIN, body(), signerKey, signature)

    /** Checks that [content] is the exact file this manifest describes. */
    fun matches(content: InputStream): Boolean {
        val (a, b, n) = digests(content)
        return n == size && MessageDigest.isEqual(a, sha256) && MessageDigest.isEqual(b, sha3_512)
    }

    fun encode(): ByteArray = CanonicalWriter("nchebe-signed-manifest", 1)
        .bytes(body()).bytes(signature.classical).bytes(signature.postQuantum).toByteArray()

    companion object {
        const val DOMAIN = "manifest"

        /**
         * Two hash functions from different families, so the manifest stays meaningful even if
         * one of them is weakened during the decades a record must be kept.
         */
        private fun digests(content: InputStream): Triple<ByteArray, ByteArray, Long> {
            val s2 = MessageDigest.getInstance("SHA-256")
            val s3 = org.bouncycastle.crypto.digests.SHA3Digest(512)
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = content.read(buf)
                if (n < 0) break
                s2.update(buf, 0, n); s3.update(buf, 0, n); total += n
            }
            return Triple(s2.digest(), ByteArray(64).also { s3.doFinal(it, 0) }, total)
        }

        private fun body(h2: ByteArray, h3: ByteArray, size: Long, name: String, signer: String, at: Long, note: String) =
            CanonicalWriter("nchebe-manifest-body", 1)
                .bytes(h2).bytes(h3).long(size).string(name).string(signer).long(at).string(note).toByteArray()

        fun create(content: InputStream, displayName: String, signerMemberId: String, signer: HybridSigner, now: Long, note: String = ""): SignedManifest {
            val (h2, h3, n) = digests(content)
            val sig = signer.sign(DOMAIN, body(h2, h3, n, displayName, signerMemberId, now, note))
            return SignedManifest(h2, h3, n, displayName, signerMemberId, now, note, sig)
        }

        fun decode(bytes: ByteArray): SignedManifest {
            val outer = CanonicalReader(bytes, "nchebe-signed-manifest", 1)
            val bodyBytes = outer.bytes()
            val sig = HybridSignature(outer.bytes(), outer.bytes())
            outer.end()
            val r = CanonicalReader(bodyBytes, "nchebe-manifest-body", 1)
            return SignedManifest(r.bytes(), r.bytes(), r.long(), r.string(), r.string(), r.long(), r.string(), sig).also { r.end() }
        }
    }
}
