package org.nchebe.crypto

import org.junit.Assume.assumeTrue
import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import java.io.File
import java.nio.file.Files
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Two-way interoperability with the reference `age` tool (v1.3+, which has post-quantum keys).
 * Skipped unless AGE_BIN (and, for key generation, AGE_KEYGEN_BIN) point at the binaries:
 *
 *     AGE_BIN=/path/to/age AGE_KEYGEN_BIN=/path/to/age-keygen ./gradlew :sdk:crypto:test
 */
class AgeInteropTest {
    private val age = System.getenv("AGE_BIN").orEmpty()
    private val keygen = System.getenv("AGE_KEYGEN_BIN").orEmpty()
    private val dir: File = Files.createTempDirectory("nchebe-interop").toFile()
    private val rnd = Random(7)

    private fun run(vararg cmd: String, stdin: ByteArray? = null): ByteArray {
        val p = ProcessBuilder(*cmd).redirectErrorStream(false).start()
        if (stdin != null) p.outputStream.use { it.write(stdin) } else p.outputStream.close()
        val out = p.inputStream.readBytes()
        val err = p.errorStream.readBytes()
        check(p.waitFor() == 0) { "${cmd.first()} failed: ${String(err)}" }
        return out
    }

    @Test fun kotlinSealsAgeOpens() {
        assumeTrue("AGE_BIN not set", age.isNotEmpty())
        val ids = List(3) { HybridIdentity.generate() }
        val keyFile = File(dir, "k.txt").apply { writeText(ids[1].encode() + "\n") }
        for (n in listOf(0, 1, 65536, 65537, 5 shl 20)) {
            val plain = ByteArray(n).also(rnd::nextBytes)
            for (armor in listOf(false, true)) {
                val sealed = Age.encrypt(plain, ids.map { it.recipient }, armor)
                val opened = run(age, "-d", "-i", keyFile.path, stdin = sealed)
                assertContentEquals(plain, opened, "size $n armor $armor")
            }
        }
    }

    @Test fun ageSealsKotlinOpens() {
        assumeTrue("AGE_BIN not set", age.isNotEmpty())
        val ids = List(2) { HybridIdentity.generate() }
        for (n in listOf(0, 1, 65536, 65537, 5 shl 20)) {
            val plain = ByteArray(n).also(rnd::nextBytes)
            val args = mutableListOf(age, "-e")
            ids.forEach { args += listOf("-r", it.recipient.encode()) }
            val sealed = run(*args.toTypedArray(), stdin = plain)
            assertContentEquals(plain, Age.decrypt(sealed, listOf(ids[1])), "size $n")
            val armored = run(*(args + "-a").toTypedArray(), stdin = plain)
            assertContentEquals(plain, Age.decrypt(armored, listOf(ids[0])), "armored size $n")
        }
    }

    /** The same 1,200 damaged copies Nchebe refuses must also be refused by the reference tool. */
    @Test fun ageRefusesEveryDamagedCopy() {
        assumeTrue("AGE_BIN not set", age.isNotEmpty())
        val id = HybridIdentity.generate()
        val keyFile = File(dir, "dmg.txt").apply { writeText(id.encode() + "\n") }
        val sealed = Age.encrypt(ByteArray(65536 + 500).also(rnd::nextBytes), listOf(id.recipient))
        assertContentEquals(sealed.let { Age.decrypt(it, listOf(id)) }, run(age, "-d", "-i", keyFile.path, stdin = sealed))
        val accepted = DamagedFiles.from(sealed).filter { (_, bad) ->
            val p = ProcessBuilder(age, "-d", "-i", keyFile.path).redirectErrorStream(true).start()
            p.outputStream.use { it.write(bad) }
            p.inputStream.readBytes()
            p.waitFor() == 0
        }.map { it.first }
        assertEquals(emptyList(), accepted, "age accepted damaged copies")
    }

    @Test fun identicalPublicKeysFromTheSameSeed() {
        assumeTrue("AGE_KEYGEN_BIN not set", keygen.isNotEmpty())
        val keyFile = File(dir, "gen.txt")
        run(keygen, "-pq", "-o", keyFile.path)
        val secret = keyFile.readLines().first { it.startsWith("AGE-SECRET-KEY-PQ-1") }
        val theirs = String(run(keygen, "-y", keyFile.path)).trim()
        assertEquals(theirs, HybridIdentity.parse(secret).recipient.encode())
    }
}
