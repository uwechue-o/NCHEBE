package org.nchebe.governance

import org.nchebe.crypto.age.HybridRecipient
import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter

/**
 * An organization's own security policy. Each community chooses its settings, but only above
 * mandatory safe minimums: no setting can downgrade below them ([violations]). Changing the
 * policy is itself a roster change, so it needs the same two approvals as adding a member.
 */
data class SecurityPolicy(
    /** Mandatory: files are sealed with the post-quantum hybrid only. */
    val requireHybridPostQuantum: Boolean = true,
    /** Mandatory: only recipients whose keys were verified in person (QR) can be sealed to. */
    val requireVerifiedRecipients: Boolean = true,
    /** Emergency recovery: any [recoveryThreshold] of [recoveryShares] trustees rebuild the recovery key. */
    val recoveryThreshold: Int = 2,
    val recoveryShares: Int = 3,
    /** Approvals needed for a membership or policy change. */
    val membershipApprovals: Int = 2,
    /** Optional: attach a hybrid-signed manifest to every sealed file. */
    val requireSignedManifests: Boolean = false,
    /** How often member keys are due for review / replacement. */
    val keyReviewIntervalDays: Int = 365,
    /** How often the team should practise recovery. */
    val recoveryDrillIntervalDays: Int = 180,
    /** Lock methods (age stanza types) that count as acceptable. Files using others are flagged for renewal. */
    val approvedLockMethods: List<String> = listOf(HybridRecipient.TYPE),
) {
    companion object {
        val DEFAULT = SecurityPolicy()

        /** Methods Nchebe accepts as post-quantum. A future standard is added here, by identifier. */
        val POST_QUANTUM_METHODS = setOf(HybridRecipient.TYPE)

        /** Returns why [p] falls below the safe minimums; empty means acceptable. */
        fun violations(p: SecurityPolicy): List<String> = buildList {
            if (!p.requireHybridPostQuantum) add("Post-quantum hybrid encryption can't be turned off.")
            if (!p.requireVerifiedRecipients) add("Recipient verification can't be turned off.")
            if (p.recoveryThreshold < 2) add("Recovery must need at least two trustees.")
            if (p.recoveryShares < p.recoveryThreshold || p.recoveryShares > 10) add("Recovery shares must be between the threshold and 10.")
            if (p.membershipApprovals < 2) add("Membership changes must need at least two approvals.")
            if (p.keyReviewIntervalDays !in 30..365) add("Keys must be reviewed at least once a year.")
            if (p.recoveryDrillIntervalDays !in 30..365) add("Recovery must be practised at least once a year.")
            if (p.approvedLockMethods.isEmpty()) add("At least one lock method must be approved.")
            if (p.approvedLockMethods.any { it !in POST_QUANTUM_METHODS }) add("Only post-quantum lock methods can be approved.")
        }

        internal fun read(r: CanonicalReader) = SecurityPolicy(
            requireHybridPostQuantum = r.bool(),
            requireVerifiedRecipients = r.bool(),
            recoveryThreshold = r.int(),
            recoveryShares = r.int(),
            membershipApprovals = r.int(),
            requireSignedManifests = r.bool(),
            keyReviewIntervalDays = r.int(),
            recoveryDrillIntervalDays = r.int(),
            approvedLockMethods = r.list { string() },
        )
    }

    val isAcceptable get() = violations(this).isEmpty()

    internal fun write(w: CanonicalWriter) {
        w.bool(requireHybridPostQuantum).bool(requireVerifiedRecipients)
            .int(recoveryThreshold).int(recoveryShares).int(membershipApprovals)
            .bool(requireSignedManifests).int(keyReviewIntervalDays).int(recoveryDrillIntervalDays)
            .list(approvedLockMethods) { string(it) }
    }
}
