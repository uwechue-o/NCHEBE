package org.nchebe.app

import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import org.nchebe.governance.Member
import org.nchebe.governance.RosterChange
import org.nchebe.governance.SecurityPolicy
import org.nchebe.governance.SignedRosterChange

/** A team member with software keys, standing in for one phone. */
class TestPerson(name: String) {
    val identity: HybridIdentity = HybridIdentity.generate()
    val signer = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate())
    val member = Member(
        id = "id-$name", displayName = name, ageRecipient = identity.recipient.encode(),
        signingKey = signer.publicKey, keyCreatedAt = 1_800_000_000, isRecoveryTrustee = true, hardwareBacked = false,
    )

    fun genesis(org: String = "riverside-newsroom") = SignedRosterChange(
        RosterChange(org, 0, RosterChange.GENESIS_PREV, add = listOf(member), policy = SecurityPolicy.DEFAULT, createdAt = 1, note = "Riverside"),
        emptyList(),
    ).withApproval(member.id, signer)
}
