package org.nchebe.archive

import org.nchebe.governance.Roster
import org.nchebe.governance.SecurityPolicy

/**
 * The readiness view: which records are protected, which still rely on older locks, and
 * whether recovery and key replacement are up to date.
 *
 * Scope: only files Nchebe manages or the group imports. It is not an enterprise scanner and
 * can't see copies outside the register.
 */
data class ReadinessReport(
    val filesManaged: Int,
    val postQuantumProtected: Int,
    val classicalOnly: Int,
    val unknown: Int,
    val notApprovedMethod: Int,
    val recoveryConfigured: Boolean,
    val recoveryDrillDue: Boolean,
    val lastDrillAt: Long?,
    val verifiedMembers: Int,
    val totalMembers: Int,
    val keysDueForReplacement: List<String>,
    val membersWithoutHardwareKeys: List<String>,
) {
    val postQuantumPercent: Int get() = if (filesManaged == 0) 100 else postQuantumProtected * 100 / filesManaged

    companion object {
        private const val DAY = 86_400L

        fun compute(
            register: ArchiveRegister,
            roster: Roster,
            now: Long,
            lastDrillAt: Long?,
            verifiedMemberIds: Set<String>,
        ): ReadinessReport {
            val policy: SecurityPolicy = roster.policy
            var pq = 0; var classic = 0; var unknown = 0; var notApproved = 0
            for (e in register.entries) {
                when {
                    e.lockMethods.isEmpty() -> unknown++
                    e.lockMethods.all { it in SecurityPolicy.POST_QUANTUM_METHODS } -> pq++
                    else -> classic++
                }
                if (e.lockMethods.isNotEmpty() && e.lockMethods.any { it !in policy.approvedLockMethods }) notApproved++
            }
            val reviewSecs = policy.keyReviewIntervalDays * DAY
            return ReadinessReport(
                filesManaged = register.entries.size,
                postQuantumProtected = pq,
                classicalOnly = classic,
                unknown = unknown,
                notApprovedMethod = notApproved,
                recoveryConfigured = roster.recoveryRecipient != null,
                recoveryDrillDue = lastDrillAt == null || now - lastDrillAt > policy.recoveryDrillIntervalDays * DAY,
                lastDrillAt = lastDrillAt,
                verifiedMembers = roster.members.keys.count { it in verifiedMemberIds },
                totalMembers = roster.members.size,
                keysDueForReplacement = roster.members.values.filter { now - it.keyCreatedAt > reviewSecs }.map { it.displayName },
                membersWithoutHardwareKeys = roster.members.values.filter { !it.hardwareBacked }.map { it.displayName },
            )
        }
    }
}
