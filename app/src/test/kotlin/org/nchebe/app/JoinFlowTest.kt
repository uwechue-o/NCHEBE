package org.nchebe.app

import org.nchebe.app.data.AppRules
import org.nchebe.app.data.Exchange
import org.nchebe.governance.Member
import org.nchebe.governance.Roster
import org.nchebe.governance.RosterChange
import org.nchebe.governance.SignedRosterChange
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The in-person join flow the Team screen drives, with every hand-over done in text the way the
 * phones exchange it: card, proposed change, approval back, and the history for the new phone.
 */
class JoinFlowTest {
    private val ana = TestPerson("Ana")
    private val ben = TestPerson("Ben")

    private fun proposeAddBen(roster: Roster): SignedRosterChange {
        val card = Member.decodeCard(ben.member.encodeCard())
        return SignedRosterChange(
            RosterChange(roster.orgId, roster.epoch + 1, roster.headHash, add = listOf(card), createdAt = 2, note = "Add Ben"),
            emptyList(),
        ).withApproval(ana.member.id, ana.signer)
    }

    @Test fun aNewMemberJoinsOnlyAfterSigningTheChangeThemselves() {
        val g = ana.genesis()
        val r0 = Roster.replay(listOf(g))
        val pending = proposeAddBen(r0)
        assertFails { r0.apply(pending) } // Ben hasn't proved he holds the keys on his card

        // Ana shows the change; Ben's phone approves it and shows it back.
        val fromBen = Exchange.decodeChange(Exchange.encodeChange(pending)).withApproval(ben.member.id, ben.signer)
        val merged = AppRules.mergeApprovals(pending, Exchange.decodeChange(Exchange.encodeChange(fromBen)))
        val r1 = r0.apply(merged)
        assertTrue(ben.member.id in r1.members)

        // Ben's phone receives the whole history, replays and checks it.
        val history = Exchange.decodeHistory(Exchange.encodeHistory(listOf(g, merged)))
        val onBensPhone = Roster.replay(history)
        assertEquals(r1.headHash.toList(), onBensPhone.headHash.toList())
        assertEquals(setOf(ana.member.id, ben.member.id), onBensPhone.members.keys)
    }

    @Test fun mergingTheSameApprovalTwiceDoesNotDuplicateIt() {
        val pending = proposeAddBen(Roster.replay(listOf(ana.genesis())))
        val merged = AppRules.mergeApprovals(pending, pending)
        assertEquals(1, merged.approvals.size)
    }

    @Test fun approvalsForADifferentChangeAreNotMerged() {
        val r0 = Roster.replay(listOf(ana.genesis()))
        val pending = proposeAddBen(r0)
        val other = SignedRosterChange(
            RosterChange(r0.orgId, r0.epoch + 1, r0.headHash, add = listOf(ben.member), createdAt = 99, note = "Something else"),
            emptyList(),
        ).withApproval(ben.member.id, ben.signer)
        assertSame(other, AppRules.mergeApprovals(pending, other))
        assertSame(other, AppRules.mergeApprovals(null, other))
    }

    @Test fun aTamperedChangeIsRefusedAfterTheRoundTrip() {
        val r0 = Roster.replay(listOf(ana.genesis()))
        val signed = proposeAddBen(r0).withApproval(ben.member.id, ben.signer)
        val c = signed.change
        val forged = SignedRosterChange(
            RosterChange(c.orgId, c.epoch, c.prevHash, add = c.add, createdAt = c.createdAt, note = "Add Ben, and trust him alone"),
            signed.approvals,
        )
        assertFails { r0.apply(Exchange.decodeChange(Exchange.encodeChange(forged))) }
    }
}
