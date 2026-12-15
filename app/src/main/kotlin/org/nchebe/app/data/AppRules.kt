package org.nchebe.app.data

import org.nchebe.archive.ReadinessReport
import org.nchebe.governance.SignedRosterChange

/** Small app rules kept free of Android types, so they can be unit-tested on the JVM. */
object AppRules {
    /** Activity log entries kept on the phone; older ones are dropped. */
    const val MAX_ACTIVITY_EVENTS = 500

    /** A stable organization id: the name as a lowercase slug, plus the founder's id prefix. */
    fun orgId(orgName: String, founderId: String): String =
        orgName.trim().lowercase().replace(Regex("[^a-z0-9]+"), "-") + "-" + founderId.take(8)

    /** A file name that can't escape the folder it is written to. */
    fun safeFileName(name: String): String = name.replace(Regex("[/\\\\]"), "_")

    /** Appends [event], keeping only the newest [MAX_ACTIVITY_EVENTS]. */
    fun appendActivity(events: List<ActivityEvent>, event: ActivityEvent): List<ActivityEvent> =
        (events + event).takeLast(MAX_ACTIVITY_EVENTS)

    /**
     * Merges approvals returned by another phone into this phone's pending change. Approvals
     * only merge when both are for exactly the same change; otherwise the incoming one is used.
     */
    fun mergeApprovals(mine: SignedRosterChange?, incoming: SignedRosterChange): SignedRosterChange =
        if (mine != null && mine.change.hash().contentEquals(incoming.change.hash())) {
            SignedRosterChange(mine.change, (mine.approvals + incoming.approvals).distinctBy { it.memberId + it.signature.postQuantum.contentHashCode() })
        } else incoming

    /** What the daily security review reminds the team about; empty means no reminder. */
    fun reviewReasons(report: ReadinessReport): List<String> = buildList {
        if (report.keysDueForReplacement.isNotEmpty()) add("keys due for replacement")
        if (report.recoveryConfigured && report.recoveryDrillDue) add("a recovery drill is due")
        if (report.classicalOnly > 0) add("${report.classicalOnly} file(s) still use classical locks")
    }
}
