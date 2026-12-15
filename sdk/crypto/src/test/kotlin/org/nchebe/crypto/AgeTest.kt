package org.nchebe.crypto

import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.AgeException
import org.nchebe.crypto.age.Armor
import org.nchebe.crypto.age.Bech32
import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.age.HybridRecipient
import org.nchebe.crypto.age.X25519Identity
import java.io.ByteArrayOutputStream
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AgeTest {
    private val rnd = Random(42)
    private fun data(n: Int) = ByteArray(n).also(rnd::nextBytes)

    private val ana = HybridIdentity.generate()
    private val ben = HybridIdentity.generate()
    private val chen = HybridIdentity.generate()

    @Test fun bech32KnownVectors() {
        // BIP-173 valid test vectors.
        assertEquals("a", Bech32.decode("A12UEL5L").first)
        assertEquals("abcdef", Bech32.decode("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw").first)
        assertFailsWith<IllegalArgumentException> { Bech32.decode("A12UEL5l") } // mixed case
        assertFailsWith<IllegalArgumentException> { Bech32.decode("a12uel5m") } // bad checksum
    }

    @Test fun keyEncodingRoundTrips() {
        val r = ana.recipient.encode()
        assertTrue(r.startsWith("age1pq1"))
        assertEquals(1959, r.length) // 1,216-byte key: about 1,950 characters
        assertEquals(ana.recipient, HybridRecipient.parse(r))
        val s = ana.encode()
        assertTrue(s.startsWith("AGE-SECRET-KEY-PQ-1"))
        assertEquals(ana.recipient, HybridIdentity.parse(s).recipient)
        // Deterministic: the same seed always gives the same public key.
        assertEquals(ana.recipient, HybridIdentity.fromSeed(ana.seedBytes()).recipient)
    }

    @Test fun roundTripAcrossChunkBoundaries() {
        val team = listOf(ana.recipient, ben.recipient, chen.recipient)
        for (n in listOf(0, 1, 100, 65535, 65536, 65537, 2 * 65536, 200_000)) {
            val plain = data(n)
            val sealed = Age.encrypt(plain, team)
            for (id in listOf(ana, ben, chen)) assertContentEquals(plain, Age.decrypt(sealed, listOf(id)), "size $n")
        }
    }

    @Test fun overheadIsAboutOnePointTwoKilobytesPerRecipient() {
        val one = Age.encrypt(ByteArray(0), listOf(ana.recipient)).size
        val three = Age.encrypt(ByteArray(0), listOf(ana.recipient, ben.recipient, chen.recipient)).size
        val perRecipient = (three - one) / 2
        assertTrue(perRecipient in 1500..1600, "per-recipient overhead $perRecipient") // 1,494-char arg + body line
    }

    @Test fun armorRoundTrip() {
        val plain = "witness statement".toByteArray()
        val armored = Age.encrypt(plain, listOf(ana.recipient), armor = true)
        assertTrue(String(armored).startsWith(Armor.BEGIN))
        assertContentEquals(plain, Age.decrypt(armored, listOf(ana)))
    }

    @Test fun outsiderCannotOpen() {
        val sealed = Age.encrypt(data(10), listOf(ana.recipient, ben.recipient))
        val e = assertFailsWith<AgeException> { Age.decrypt(sealed, listOf(chen)) }
        assertEquals(AgeException.Kind.NO_MATCH, e.kind)
    }

    @Test fun refusesToMixPostQuantumAndClassical() {
        val classic = X25519Identity.generate()
        val e = assertFailsWith<AgeException> { Age.encrypt(data(1), listOf(ana.recipient, classic.recipient)) }
        assertEquals(AgeException.Kind.INCOMPATIBLE_RECIPIENTS, e.kind)
    }

    @Test fun classicalX25519StillReadable() {
        val classic = X25519Identity.generate()
        val plain = data(70_000)
        val sealed = Age.encrypt(plain, listOf(classic.recipient))
        assertContentEquals(plain, Age.decrypt(sealed, listOf(X25519Identity.parse(classic.encode()))))
        assertFalse(Age.inspect(sealed).isPostQuantum)
    }

    @Test fun everySingleByteModificationIsRejected() {
        val sealed = Age.encrypt(data(300), listOf(ana.recipient))
        var rejected = 0
        for (i in sealed.indices) {
            val bad = sealed.copyOf()
            bad[i] = (bad[i].toInt() xor 0x01).toByte()
            try {
                Age.decrypt(bad, listOf(ana))
            } catch (_: AgeException) {
                rejected++
            }
        }
        assertEquals(sealed.size, rejected)
    }

    @Test fun overAThousandDamagedFilesAreAllRejected() {
        val sealed = Age.encrypt(data(65536 + 500), listOf(ana.recipient))
        val damaged = DamagedFiles.from(sealed)
        assertEquals(DamagedFiles.COUNT, damaged.size)
        val accepted = damaged.filter { (_, bad) ->
            try {
                Age.decrypt(bad, listOf(ana)); true
            } catch (_: AgeException) {
                false
            }
        }.map { it.first }
        assertTrue(accepted.isEmpty(), "accepted damaged copies: $accepted")
    }

    @Test fun truncationAndExtensionAreRejected() {
        val sealed = Age.encrypt(data(3 * 65536 + 10), listOf(ana.recipient))
        val chunk = 65536 + 16
        for (bad in listOf(
            sealed.copyOf(sealed.size - 1),
            sealed.copyOf(sealed.size - 26),          // final chunk removed entirely
            sealed.copyOf(sealed.size - 26 - chunk),  // final and one full chunk removed
            sealed + byteArrayOf(0),                  // trailing data
        )) {
            assertFailsWith<AgeException> { Age.decrypt(bad, listOf(ana)) }
        }
    }

    @Test fun inspectReadsLockMethodsWithoutKeys() {
        val sealed = Age.encrypt(data(5), listOf(ana.recipient, ben.recipient))
        val info = Age.inspect(sealed)
        assertEquals(listOf("mlkem768x25519", "mlkem768x25519"), info.stanzaTypes)
        assertTrue(info.isPostQuantum)
    }

    @Test fun headerOnlyRenewalKeepsPayloadBytes() {
        val plain = data(150_000)
        val sealed = Age.encrypt(plain, listOf(ana.recipient, ben.recipient))
        val out = ByteArrayOutputStream()
        Age.rewrapHeader(sealed.inputStream(), listOf(ana), listOf(ana.recipient, chen.recipient), out)
        val renewed = out.toByteArray()
        assertContentEquals(plain, Age.decrypt(renewed, listOf(chen)))
        assertFailsWith<AgeException> { Age.decrypt(renewed, listOf(ben)) }
        // The payload (nonce + chunks) is byte-for-byte identical.
        val payloadLen = plain.size + 16 + 3 * 16
        assertContentEquals(sealed.copyOfRange(sealed.size - payloadLen, sealed.size), renewed.copyOfRange(renewed.size - payloadLen, renewed.size))
    }

    @Test fun fullRenewalUsesFreshPayload() {
        val plain = data(1000)
        val sealed = Age.encrypt(plain, listOf(ana.recipient, ben.recipient))
        val out = ByteArrayOutputStream()
        Age.reencrypt(sealed.inputStream(), listOf(ana), listOf(ana.recipient, chen.recipient), out)
        val renewed = out.toByteArray()
        assertContentEquals(plain, Age.decrypt(renewed, listOf(chen)))
        assertFalse(sealed.takeLast(1016).toByteArray().contentEquals(renewed.takeLast(1016).toByteArray()))
    }
}
