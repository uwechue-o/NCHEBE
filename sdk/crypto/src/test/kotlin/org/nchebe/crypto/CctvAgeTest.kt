package org.nchebe.crypto

import org.nchebe.crypto.Vectors.toHex
import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.AgeException
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.zip.InflaterInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The age project's official test suite (C2SP CCTV, see resources/vectors/README.md), run
 * against Nchebe's reader. Each vector is one age file plus the outcome every implementation
 * must produce. Passphrase (scrypt) vectors are skipped: Nchebe deliberately refuses
 * passphrase-encrypted files.
 */
class CctvAgeTest {
    private class Vector(val name: String, val fields: Map<String, List<String>>, val file: ByteArray) {
        val expect get() = fields.getValue("expect").single()
        val passphrase get() = "passphrase" in fields
    }

    private fun load(name: String): Vector {
        val raw = Vectors.bytes("cctv-age/$name")
        var i = 0
        val fields = LinkedHashMap<String, MutableList<String>>()
        while (true) {
            val eol = (i until raw.size).first { raw[it] == '\n'.code.toByte() }
            val line = String(raw, i, eol - i, Charsets.UTF_8)
            i = eol + 1
            if (line.isEmpty()) break
            val (k, v) = line.split(": ", limit = 2)
            fields.getOrPut(k) { mutableListOf() }.add(v)
        }
        var file = raw.copyOfRange(i, raw.size)
        if (fields["compressed"]?.single() == "zlib") file = InflaterInputStream(ByteArrayInputStream(file)).readBytes()
        return Vector(name, fields, file)
    }

    private class Outcome(val result: String, val releasedSha256: String)

    /** Decrypts as an application would, hashing every byte released before any error. */
    private fun run(v: Vector): Outcome {
        val sha = MessageDigest.getInstance("SHA-256")
        val result = try {
            val ids = v.fields["identity"].orEmpty().map { Age.parseIdentity(it) }
            Age.decryptingStream(ByteArrayInputStream(v.file), ids).use { s ->
                val buf = ByteArray(4096)
                while (true) {
                    val n = s.read(buf)
                    if (n < 0) break
                    sha.update(buf, 0, n)
                }
            }
            "success"
        } catch (e: AgeException) {
            e.kind.name
        } catch (e: Exception) {
            "crash ${e.javaClass.simpleName}: ${e.message}"
        }
        return Outcome(result, sha.digest().toHex())
    }

    /** CCTV outcome -> the AgeException kinds Nchebe may report for it. */
    private val accepted = mapOf(
        "success" to setOf("success"),
        "no match" to setOf("NO_MATCH"),
        "HMAC failure" to setOf("TAMPERED"),
        "header failure" to setOf("MALFORMED", "UNSUPPORTED"),
        "payload failure" to setOf("TAMPERED", "MALFORMED"),
        "armor failure" to setOf("MALFORMED"),
    )

    @Test fun officialAgeTestSuite() {
        val vectors = Vectors.list("cctv-age").map(::load)
        assertEquals(147, vectors.size)
        val runnable = vectors.filterNot { it.passphrase }
        val problems = mutableListOf<String>()
        for (v in runnable) {
            val o = run(v)
            val ok = accepted.getValue(v.expect)
            if (o.result !in ok) problems += "${v.name}: expected ${v.expect}, got ${o.result}"
            val payload = v.fields["payload"]?.single()
            if (payload != null && o.result.let { it == "success" || v.expect == "payload failure" } && o.releasedSha256 != payload) {
                problems += "${v.name}: released plaintext doesn't match the expected payload"
            }
        }
        println("CCTV age: ${runnable.size} vectors run, ${vectors.size - runnable.size} passphrase vectors skipped, ${problems.size} problems")
        assertTrue(problems.isEmpty(), problems.joinToString("\n"))
    }

    @Test fun passphraseFilesAreRefusedNotMisread() {
        for (v in Vectors.list("cctv-age").map(::load).filter { it.passphrase && it.expect == "success" }) {
            val r = run(v).result
            assertTrue(r == "UNSUPPORTED" || r == "NO_MATCH", "${v.name}: $r")
        }
    }
}
