package org.nchebe.lab

import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.age.X25519Identity
import org.nchebe.crypto.age.XWing
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.HybridVerifier
import org.nchebe.crypto.sign.MessageSigner
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import java.io.OutputStream

/**
 * The Quantum lab: reproducible measurements for the open dataset, asking whether affordable
 * Android phones can provide practical post-quantum security without excluding communities
 * with fewer resources.
 *
 * Pure JVM, so the same code runs on phones and on a desktop baseline. Device facts (model,
 * SoC, Android version, Keystore hardware, battery drain, peak memory) are added by the app,
 * which can see them.
 */
object QuantumLab {
    data class Timing(val name: String, val iterations: Int, val medianMicros: Double, val p90Micros: Double)

    data class Result(
        val timings: List<Timing>,
        val throughputMBps: Map<String, Double>,
        val overheadBytes: Map<String, Int>,
        val sizes: Map<String, Int>,
    ) {
        /** One CSV row per metric: metric,unit,value. Device columns are prepended by the app. */
        fun toCsv(): String = buildString {
            appendLine("metric,unit,value")
            timings.forEach {
                appendLine("${it.name}.median,us,${"%.1f".format(it.medianMicros)}")
                appendLine("${it.name}.p90,us,${"%.1f".format(it.p90Micros)}")
            }
            throughputMBps.forEach { (k, v) -> appendLine("$k,MB/s,${"%.2f".format(v)}") }
            overheadBytes.forEach { (k, v) -> appendLine("$k,bytes,$v") }
            sizes.forEach { (k, v) -> appendLine("$k,bytes,$v") }
        }
    }

    /** Times [block] [iterations] times after [warmup] runs. */
    fun time(name: String, iterations: Int, warmup: Int = 3, block: () -> Unit): Timing {
        repeat(warmup) { block() }
        val samples = DoubleArray(iterations) {
            val t0 = System.nanoTime()
            block()
            (System.nanoTime() - t0) / 1000.0
        }
        samples.sort()
        return Timing(name, iterations, samples[iterations / 2], samples[(iterations * 9) / 10])
    }

    /**
     * Runs the full suite. [iterations] trades accuracy for battery and time; 20 is a
     * reasonable default on a budget phone. [progress] receives (step, totalSteps).
     */
    fun run(iterations: Int = 20, throughputBytes: Int = 8 shl 20, progress: (Int, Int) -> Unit = { _, _ -> }): Result {
        val total = 9
        var step = 0
        fun tick() = progress(++step, total)

        val timings = ArrayList<Timing>()
        val id = HybridIdentity.generate()
        val keys = XWing.expand(id.seedBytes())
        val pk = keys.publicKey

        timings += time("xwing.keygen", iterations) { XWing.expand(HybridIdentity.generate().seedBytes()) }; tick()
        timings += time("xwing.encapsulate", iterations) { XWing.encapsulate(pk) }; tick()
        val (_, ct) = XWing.encapsulate(pk)
        timings += time("xwing.decapsulate", iterations) { XWing.decapsulate(keys, ct) }; tick()

        val classic = X25519Identity.generate()
        timings += time("x25519.wrap", iterations) { classic.recipient.wrap(ByteArray(16)) }; tick()

        val ecdsa = JcaEcdsaSigner.generate()
        val mldsa = SoftwareMlDsaSigner.generate()
        val hybrid = HybridSigner(ecdsa, mldsa)
        val msg = ByteArray(256)
        timings += time("mldsa65.sign", iterations) { mldsa.sign(msg) }; tick()
        timings += time("ecdsa.sign", iterations) { ecdsa.sign(msg) }; tick()
        val sig = hybrid.sign("lab", msg)
        timings += time("hybrid.verify", iterations) { HybridVerifier.verify("lab", msg, hybrid.publicKey, sig) }; tick()

        // File throughput: sealing and opening, streamed, constant memory.
        val data = ByteArray(throughputBytes).also { java.util.Random(1).nextBytes(it) }
        val sealStart = System.nanoTime()
        val sealed = Age.encrypt(data, listOf(id.recipient))
        val sealSecs = (System.nanoTime() - sealStart) / 1e9
        tick()
        val openStart = System.nanoTime()
        Age.decryptingStream(sealed.inputStream(), listOf(id)).use { it.copyTo(Discard) }
        val openSecs = (System.nanoTime() - openStart) / 1e9
        tick()

        val oneRecipient = Age.encrypt(ByteArray(0), listOf(id.recipient)).size
        val twoRecipients = Age.encrypt(ByteArray(0), listOf(id.recipient, HybridIdentity.generate().recipient)).size
        val classicOne = Age.encrypt(ByteArray(0), listOf(classic.recipient)).size

        keys.destroy(); id.destroy()
        val mb = throughputBytes / 1e6
        return Result(
            timings = timings,
            throughputMBps = mapOf("seal.throughput" to mb / sealSecs, "open.throughput" to mb / openSecs),
            overheadBytes = mapOf(
                "header.pq.per_recipient" to (twoRecipients - oneRecipient),
                "header.classic.one_recipient" to classicOne,
                "payload.per_64KiB_chunk" to 16,
            ),
            sizes = mapOf(
                "xwing.public_key" to XWing.PUBLIC_KEY_SIZE,
                "xwing.ciphertext" to XWing.CIPHERTEXT_SIZE,
                "mldsa65.public_key" to mldsa.publicKey.encoded.size,
                "mldsa65.signature" to sig.postQuantum.size,
                "ecdsa.signature" to sig.classical.size,
            ),
        )
    }

    /** Benchmarks an externally provided signer, e.g. an Android Keystore ML-DSA key in TEE or StrongBox. */
    fun timeSigner(name: String, signer: MessageSigner, iterations: Int = 10): Timing =
        time(name, iterations, warmup = 1) { signer.sign(ByteArray(256)) }

    private object Discard : OutputStream() {
        override fun write(b: Int) {}
        override fun write(b: ByteArray, off: Int, len: Int) {}
    }
}
