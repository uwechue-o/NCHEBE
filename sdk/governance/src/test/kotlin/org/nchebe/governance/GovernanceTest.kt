package org.nchebe.governance

import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class GovernanceTest {
    private class Person(name: String) {
        val signer = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate())
        val identity = HybridIdentity.generate()
        val member = Member(
            id = "id-$name", displayName = name, ageRecipient = identity.recipient.encode(),
            signingKey = signer.publicKey, keyCreatedAt = 1_800_000_000, isRecoveryTrustee = true, hardwareBacked = false,
        )
    }

    private val ana = Person("Ana")
    private val ben = Person("Ben")
    private val chen = Person("Chen")
    private val org = "org-newsroom"

    private fun genesis() = SignedRosterChange(
        RosterChange(org, 0, RosterChange.GENESIS_PREV, add = listOf(ana.member), policy = SecurityPolicy.DEFAULT, createdAt = 1),
        emptyList(),
    ).withApproval(ana.member.id, ana.signer)

    private fun SignedRosterChange.by(vararg ps: Person) = ps.fold(this) { s, p -> s.withApproval(p.member.id, p.signer) }

    private fun threeMemberHistory(): List<SignedRosterChange> {
        val g = genesis()
        val r0 = Roster.replay(listOf(g))
        val addBen = SignedRosterChange(RosterChange(org, 1, r0.headHash, add = listOf(ben.member), createdAt = 2), emptyList()).by(ana, ben)
        val r1 = r0.apply(addBen)
        val addChen = SignedRosterChange(RosterChange(org, 2, r1.headHash, add = listOf(chen.member), createdAt = 3), emptyList()).by(ana, ben, chen)
        return listOf(g, addBen, addChen)
    }

    // ------------------------------------------------------------- Shamir

    @Test fun anyTwoOfThreeSharesRebuildTheSecret() {
        val secret = ByteArray(32) { it.toByte() }
        val shares = Shamir.split(secret, 2, 3)
        for (i in 0 until 3) for (j in 0 until 3) if (i != j) {
            assertContentEquals(secret, Shamir.combine(listOf(shares[i], shares[j])))
        }
        assertFailsWith<IllegalArgumentException> { Shamir.combine(listOf(shares[0])) }
        assertFailsWith<IllegalArgumentException> { Shamir.combine(listOf(shares[0], shares[0])) }
    }

    @Test fun threeOfFiveAndShareEncoding() {
        val secret = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val shares = Shamir.split(secret, 3, 5).map { Shamir.Share.decode(it.encode()) }
        assertContentEquals(secret, Shamir.combine(listOf(shares[4], shares[1], shares[2])))
        assertFailsWith<IllegalArgumentException> { Shamir.combine(shares.take(2)) }
    }

    @Test fun sharesFromDifferentSplitsAreRefused() {
        val a = Shamir.split(ByteArray(32), 2, 3)
        val b = Shamir.split(ByteArray(32), 2, 3)
        assertFailsWith<IllegalArgumentException> { Shamir.combine(listOf(a[0], b[1])) }
    }

    @Test fun recoveryDrillAndRebuild() {
        val setup = Recovery.createRecoveryKey(SecurityPolicy.DEFAULT)
        assertTrue(Recovery.drill(setup.shares.take(2), setup.recipient))
        assertFalse(Recovery.drill(setup.shares.take(1), setup.recipient))
        // The rebuilt identity opens files sealed to the recovery recipient.
        val sealed = Age.encrypt("archive".toByteArray(), listOf(ana.identity.recipient, setup.recipient))
        val rebuilt = Recovery.rebuild(listOf(setup.shares[2], setup.shares[0]), setup.recipient)
        assertEquals("archive", String(Age.decrypt(sealed, listOf(rebuilt))))
    }

    // ------------------------------------------------------------- policy

    @Test fun policyCannotDowngradeBelowSafeMinimums() {
        assertTrue(SecurityPolicy.DEFAULT.isAcceptable)
        assertFalse(SecurityPolicy(requireHybridPostQuantum = false).isAcceptable)
        assertFalse(SecurityPolicy(membershipApprovals = 1).isAcceptable)
        assertFalse(SecurityPolicy(recoveryThreshold = 1).isAcceptable)
        assertFalse(SecurityPolicy(keyReviewIntervalDays = 1000).isAcceptable)
        assertFalse(SecurityPolicy(approvedLockMethods = listOf("X25519")).isAcceptable)
        assertTrue(SecurityPolicy(keyReviewIntervalDays = 90, requireSignedManifests = true).isAcceptable)
    }

    // ------------------------------------------------------------- roster

    @Test fun historyReplaysToTheSameHashOnEveryPhone() {
        val h = threeMemberHistory()
        val a = Roster.replay(h)
        val b = Roster.replay(h.map { SignedRosterChange.decode(it.encode()) }) // as received over QR
        assertEquals(3, a.members.size)
        assertEquals(a.hashHex(), b.hashHex())
        assertEquals(2L, a.epoch)
    }

    @Test fun membershipChangeNeedsTwoApprovals() {
        val r1 = Roster.replay(threeMemberHistory().take(2)) // Ana + Ben
        val addChen = RosterChange(org, 2, r1.headHash, add = listOf(chen.member), createdAt = 3)
        val onlyAna = SignedRosterChange(addChen, emptyList()).by(ana, chen)
        assertFailsWith<RosterException> { r1.apply(onlyAna) }
        r1.apply(SignedRosterChange(addChen, emptyList()).by(ana, ben, chen))
    }

    @Test fun newKeysMustProvePossession() {
        val r1 = Roster.replay(threeMemberHistory().take(2))
        val addChen = RosterChange(org, 2, r1.headHash, add = listOf(chen.member), createdAt = 3)
        assertFailsWith<RosterException> { r1.apply(SignedRosterChange(addChen, emptyList()).by(ana, ben)) }
    }

    @Test fun removedMemberCannotApproveOwnRemovalAndRemainingPairDecides() {
        val r2 = Roster.replay(threeMemberHistory())
        val removeBen = RosterChange(org, 3, r2.headHash, remove = listOf(ben.member.id), createdAt = 4)
        assertFailsWith<RosterException> { r2.apply(SignedRosterChange(removeBen, emptyList()).by(ana, ben)) }
        val r3 = r2.apply(SignedRosterChange(removeBen, emptyList()).by(ana, chen))
        assertEquals(setOf("Ana", "Chen"), r3.members.values.map { it.displayName }.toSet())
    }

    @Test fun keyReplacementNeedsOldApprovalsAndNewProof() {
        val r2 = Roster.replay(threeMemberHistory())
        val newBen = Person("Ben")
        val updated = newBen.member.copy(id = ben.member.id, keyCreatedAt = 1_900_000_000)
        val change = RosterChange(org, 3, r2.headHash, update = listOf(updated), createdAt = 5)
        val signed = SignedRosterChange(change, emptyList()).by(ana, chen).withApproval(ben.member.id, newBen.signer)
        val r3 = r2.apply(signed)
        assertEquals(1_900_000_000, r3.members.getValue(ben.member.id).keyCreatedAt)
    }

    @Test fun historyCannotBeRewritten() {
        val h = threeMemberHistory()
        val r1 = Roster.replay(h.take(2))
        // A change that does not extend the current head is refused, even if properly signed.
        val fork = SignedRosterChange(RosterChange(org, 2, ByteArray(32), add = listOf(chen.member), createdAt = 3), emptyList()).by(ana, ben, chen)
        assertFailsWith<RosterException> { r1.apply(fork) }
        // Tampering with a past change breaks its signatures.
        val tampered = RosterChange(org, 1, h[1].change.prevHash, add = listOf(ben.member.copy(displayName = "Mallory")), createdAt = 2)
        assertFailsWith<RosterException> { Roster.replay(listOf(h[0], SignedRosterChange(tampered, h[1].approvals), h[2])) }
    }

    @Test fun policyDowngradeIsRefusedEvenWithApprovals() {
        val r2 = Roster.replay(threeMemberHistory())
        val weak = RosterChange(org, 3, r2.headHash, policy = SecurityPolicy(membershipApprovals = 1), createdAt = 6)
        assertFailsWith<RosterException> { r2.apply(SignedRosterChange(weak, emptyList()).by(ana, ben, chen)) }
        val stricter = RosterChange(org, 3, r2.headHash, policy = SecurityPolicy(keyReviewIntervalDays = 90), createdAt = 6)
        assertEquals(90, r2.apply(SignedRosterChange(stricter, emptyList()).by(ana, ben)).policy.keyReviewIntervalDays)
    }

    @Test fun sealingRecipientsIncludeRecoveryKey() {
        val r2 = Roster.replay(threeMemberHistory())
        val setup = Recovery.createRecoveryKey(r2.policy)
        val change = RosterChange(org, 3, r2.headHash, recoveryRecipient = setup.recipient.encode(), createdAt = 7)
        val r3 = r2.apply(SignedRosterChange(change, emptyList()).by(ana, ben))
        assertEquals(4, r3.sealingRecipients().size)
        assertNotEquals(r2.hashHex(), r3.hashHex())
    }
}
