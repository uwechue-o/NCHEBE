package org.nchebe.crypto

import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.nchebe.crypto.Vectors.toHex
import org.nchebe.crypto.age.XWing
import org.nchebe.crypto.sign.PublicKeyRef
import org.nchebe.crypto.sign.SignatureAlgorithm
import org.nchebe.crypto.sign.SignatureVerifier
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Known-answer tests: Nchebe's post-quantum building blocks must reproduce the exact outputs
 * published with each standard, not merely agree with themselves.
 */
class KnownAnswerTest {

    // ------------------------------------------------------------------ X-Wing

    private data class XWingVector(val seed: String, val pk: String, val eseed: String, val ct: String, val ss: String)

    /** The three vectors in spec/test-vectors.json of draft-connolly-cfrg-xwing-kem. */
    private fun xwingVectors(): List<XWingVector> {
        val json = Vectors.text("xwing-test-vectors.json")
        return Regex("\\{[^{}]*\\}").findAll(json).map { m ->
            fun field(k: String) = Regex("\"$k\"\\s*:\\s*\"([0-9a-f]+)\"").find(m.value)!!.groupValues[1]
            XWingVector(field("seed"), field("pk"), field("eseed"), field("ct"), field("ss"))
        }.toList()
    }

    @Test fun xwingMatchesThePublishedVectors() {
        val vs = xwingVectors()
        assertEquals(3, vs.size)
        for ((i, v) in vs.withIndex()) {
            val keys = XWing.expand(Vectors.hex(v.seed))
            assertEquals(v.pk, keys.publicKey.toHex(), "vector $i: public key")

            val (ss, ct) = XWing.encapsulateDerand(Vectors.hex(v.pk), Vectors.hex(v.eseed))
            assertEquals(v.ct, ct.toHex(), "vector $i: ciphertext")
            assertEquals(v.ss, ss.toHex(), "vector $i: shared secret from encapsulation")

            assertEquals(v.ss, XWing.decapsulate(keys, Vectors.hex(v.ct)).toHex(), "vector $i: shared secret from decapsulation")
        }
    }

    // ------------------------------------------------------------------ ML-KEM-768

    private val mlKem = MLKEMParameters.ml_kem_768

    /**
     * Accumulated ML-KEM-768 test for final FIPS 203, as in Go's crypto/internal/fips140/mlkem
     * TestAccumulated: [n] key pairs, encapsulations and decapsulations driven by one SHAKE128
     * stream, all outputs fed into another, whose first 32 bytes must match Go's published value.
     * (CCTV's own accumulated values predate the final standard.) Encapsulation goes through
     * X-Wing's own ML-KEM path.
     */
    private fun accumulatedMlKem768(n: Int): String {
        val rng = SHAKEDigest(128)
        val acc = SHAKEDigest(128)
        fun draw(len: Int) = ByteArray(len).also { rng.doOutput(it, 0, len) }
        fun absorb(b: ByteArray) = acc.update(b, 0, b.size)
        val xPublic = XWing.expand(ByteArray(32)).xPublic
        repeat(n) { i ->
            val sk = MLKEMPrivateKeyParameters(mlKem, draw(64)) // d || z
            absorb(sk.publicKey)
            val m = draw(32)
            val (_, ct) = XWing.encapsulateDerand(sk.publicKey + xPublic, m + ByteArray(32) { 1 })
            val ctM = ct.copyOfRange(0, XWing.ML_KEM_CIPHERTEXT_SIZE)
            val k = MLKEMExtractor(sk).extractSecret(ctM)
            absorb(ctM); absorb(k)
            absorb(MLKEMExtractor(sk).extractSecret(draw(XWing.ML_KEM_CIPHERTEXT_SIZE))) // implicit rejection
        }
        return ByteArray(32).also { acc.doFinal(it, 0, 32) }.toHex()
    }

    @Test fun mlKem768MatchesTheAccumulatedVectors() {
        assertEquals("1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415", accumulatedMlKem768(100))
        assertEquals("8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc", accumulatedMlKem768(10_000))
    }

    /** Decapsulation must compare ciphertexts in full, not stop at a zero byte like strcmp(). */
    @Test fun mlKem768StrcmpVectors() {
        val lines = Vectors.text("ml-kem-768-strcmp.txt").lines().filter { " = " in it }.map { it.split(" = ", limit = 2) }
        val groups = lines.chunked(3)
        assertTrue(groups.isNotEmpty())
        for ((i, g) in groups.withIndex()) {
            assertEquals(listOf("dk", "c", "K"), g.map { it[0] }, "group $i")
            val dk = MLKEMPrivateKeyParameters(mlKem, Vectors.hex(g[0][1]))
            val k = MLKEMExtractor(dk).extractSecret(Vectors.hex(g[1][1]))
            assertEquals(g[2][1], k.toHex(), "group $i")
        }
    }

    /** Every published invalid encapsulation key (coefficients not reduced mod q) is refused. */
    @Test fun badMlKemEncapsulationKeysAreRefused() {
        val keys = java.util.zip.GZIPInputStream(java.io.ByteArrayInputStream(Vectors.bytes("ml-kem-768-bad-encapsulation-keys.txt.gz")))
            .bufferedReader().readLines().filter { it.isNotBlank() }
        assertEquals(780, keys.size)
        val xPublic = XWing.expand(ByteArray(32)).xPublic
        for ((i, ek) in keys.withIndex()) {
            assertFailsWith<IllegalArgumentException>("key $i") { XWing.encapsulate(Vectors.hex(ek) + xPublic) }
        }
    }

    // ------------------------------------------------------------------ ML-DSA-65

    /**
     * CCTV's accumulated ML-DSA-65 test: [n] key pairs from seeds read out of one SHAKE128 stream,
     * each public key and deterministic signature of the empty message fed into another, whose
     * first 32 bytes must match the published value.
     */
    private fun accumulatedMlDsa65(n: Int): String {
        val seeds = SHAKEDigest(128)
        val acc = SHAKEDigest(128)
        val seedStream = ByteArray(32 * n).also { seeds.doFinal(it, 0, it.size) }
        for (i in 0 until n) {
            val seed = seedStream.copyOfRange(32 * i, 32 * i + 32)
            val signer = SoftwareMlDsaSigner.fromSeed(seed, SignatureAlgorithm.ML_DSA_65)
            val pk = signer.publicKey.encoded
            acc.update(pk, 0, pk.size)
            val sig = MLDSASigner().run {
                init(true, MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed))
                generateSignature()
            }
            acc.update(sig, 0, sig.size)
            assertTrue(SignatureVerifier.verify(PublicKeyRef(SignatureAlgorithm.ML_DSA_65, pk), ByteArray(0), sig), "signature $i")
        }
        return ByteArray(32).also { acc.doFinal(it, 0, 32) }.toHex()
    }

    @Test fun mlDsa65MatchesTheAccumulatedVectors() {
        assertEquals("8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199", accumulatedMlDsa65(100))
    }

    @Test fun mlDsa65MatchesTheTenThousandIterationAccumulatedVector() {
        assertEquals("5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329", accumulatedMlDsa65(10_000))
    }
}
