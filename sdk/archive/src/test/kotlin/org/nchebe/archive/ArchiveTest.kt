package org.nchebe.archive

import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.age.X25519Identity
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import org.nchebe.governance.Member
import org.nchebe.governance.Roster
import org.nchebe.governance.RosterChange
import org.nchebe.governance.SignedRosterChange
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ArchiveTest {
    private val now = 1_900_000_000L
    private val signer = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate())
    private val anaId = HybridIdentity.generate()
    private val ana = Member("ana", "Ana", anaId.recipient.encode(), signer.publicKey, now - 400 * 86_400L, true, false)

    private val roster = Roster.replay(listOf(
        SignedRosterChange(RosterChange("org", 0, RosterChange.GENESIS_PREV, add = listOf(ana), createdAt = 1), emptyList())
            .withApproval("ana", signer),
    ))

    @Test fun readinessCountsLocksAndDueItems() {
        val reg = ArchiveRegister()
        val pq = Age.inspect(Age.encrypt(ByteArray(1), listOf(anaId.recipient)))
        val classic = Age.inspect(Age.encrypt(ByteArray(1), listOf(X25519Identity.generate().recipient)))
        repeat(3) { reg.upsert(ArchiveEntry.fromHeader("pq$it", "pq$it", pq, listOf("ana"), 0, now)) }
        reg.upsert(ArchiveEntry.fromHeader("c", "old.pdf", classic, emptyList(), 0, now))
        reg.upsert(ArchiveEntry("u", "unknown", emptyList(), emptyList(), 0, now))

        val r = ReadinessReport.compute(reg, roster, now, lastDrillAt = null, verifiedMemberIds = setOf("ana"))
        assertEquals(5, r.filesManaged)
        assertEquals(3, r.postQuantumProtected)
        assertEquals(1, r.classicalOnly)
        assertEquals(1, r.unknown)
        assertEquals(60, r.postQuantumPercent)
        assertTrue(r.recoveryDrillDue)
        assertFalse(r.recoveryConfigured)
        assertEquals(listOf("Ana"), r.keysDueForReplacement) // keys are 400 days old, policy says 365
    }

    @Test fun registerRoundTrips() {
        val reg = ArchiveRegister(listOf(ArchiveEntry("f", "file", listOf("mlkem768x25519"), listOf("ana"), 3, now)))
        reg.recordRenewal("f", RenewalRecord(now + 1, RenewalKind.HEADER_ONLY, listOf("mlkem768x25519"), 4, "ana"), listOf("ana", "ben"))
        val back = ArchiveRegister.decode(reg.encode())
        assertEquals(reg.entries, back.entries)
    }

    @Test fun plannerChoosesFullForFormerMembersAndClassicLocks() {
        val reg = ArchiveRegister(listOf(
            ArchiveEntry("ok", "ok", listOf("mlkem768x25519"), listOf("ana"), 0, now),
            ArchiveEntry("left", "left", listOf("mlkem768x25519"), listOf("ana", "ben"), 0, now),
            ArchiveEntry("old", "old", listOf("X25519"), listOf("ana"), 0, now),
        ))
        val plan = RenewalPlanner.plan(reg, roster).associate { it.entry.fileId to it.kind }
        assertEquals(mapOf("left" to RenewalKind.FULL_REENCRYPTION, "old" to RenewalKind.FULL_REENCRYPTION), plan)
    }

    @Test fun renewFileVerifiesBeforeReplacing() {
        val dir = Files.createTempDirectory("nchebe").toFile()
        val ben = HybridIdentity.generate()
        val f = File(dir, "a.age").apply { writeBytes(Age.encrypt("record".toByteArray(), listOf(anaId.recipient))) }
        assertTrue(RenewalPlanner.renewFile(f, RenewalKind.HEADER_ONLY, listOf(anaId), listOf(anaId.recipient, ben.recipient), listOf(ben)))
        assertEquals("record", String(Age.decrypt(f.readBytes(), listOf(ben))))
        // Verification with a key that can't open the new copy fails and leaves the file untouched.
        val before = f.readBytes()
        assertFalse(RenewalPlanner.renewFile(f, RenewalKind.FULL_REENCRYPTION, listOf(anaId), listOf(anaId.recipient), listOf(ben)))
        assertTrue(before.contentEquals(f.readBytes()))
    }

    @Test fun manifestDetectsChangesAndWrongSigner() {
        val content = "witness statement, 2027-03-01".toByteArray()
        val m = SignedManifest.create(content.inputStream(), "statement.txt", "ana", signer, now)
        val back = SignedManifest.decode(m.encode())
        assertTrue(back.verify(signer.publicKey))
        assertTrue(back.matches(content.inputStream()))
        assertFalse(back.matches("witness statement, 2027-03-02".toByteArray().inputStream()))
        val other = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate())
        assertFalse(back.verify(other.publicKey))
    }
}
