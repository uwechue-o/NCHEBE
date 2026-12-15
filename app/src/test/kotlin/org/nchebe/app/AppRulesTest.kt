package org.nchebe.app

import org.nchebe.app.data.ActivityEvent
import org.nchebe.app.data.AppRules
import org.nchebe.archive.ReadinessReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AppRulesTest {
    @Test fun organizationIdIsASlugPlusTheFoundersIdPrefix() {
        assertEquals("riverside-newsroom-0123abcd", AppRules.orgId("  Riverside Newsroom ", "0123abcdef99"))
        assertEquals("a-b-c-0123abcd", AppRules.orgId("A/B..C", "0123abcdef99"))
    }

    @Test fun fileNamesCannotEscapeTheirFolder() {
        assertEquals(".._.._secrets.txt", AppRules.safeFileName("../../secrets.txt"))
        assertEquals("a_b_c.pdf", AppRules.safeFileName("a\\b/c.pdf"))
        assertEquals("interview notes.m4a", AppRules.safeFileName("interview notes.m4a"))
        assertFalse('/' in AppRules.safeFileName("/etc/passwd"))
    }

    @Test fun activityLogKeepsOnlyTheNewestEvents() {
        var log = emptyList<ActivityEvent>()
        for (i in 1..AppRules.MAX_ACTIVITY_EVENTS + 25) log = AppRules.appendActivity(log, ActivityEvent(i.toLong(), "event $i"))
        assertEquals(AppRules.MAX_ACTIVITY_EVENTS, log.size)
        assertEquals(26L, log.first().at)
        assertEquals("event ${AppRules.MAX_ACTIVITY_EVENTS + 25}", log.last().text)
    }

    private fun report(
        keysDue: List<String> = emptyList(), recovery: Boolean = true, drillDue: Boolean = false, classical: Int = 0,
    ) = ReadinessReport(
        filesManaged = 3, postQuantumProtected = 3 - classical, classicalOnly = classical, unknown = 0, notApprovedMethod = 0,
        recoveryConfigured = recovery, recoveryDrillDue = drillDue, lastDrillAt = null, verifiedMembers = 2, totalMembers = 2,
        keysDueForReplacement = keysDue, membersWithoutHardwareKeys = emptyList(),
    )

    @Test fun noReminderWhenEverythingIsInOrder() {
        assertTrue(AppRules.reviewReasons(report()).isEmpty())
    }

    @Test fun reminderListsEachReason() {
        assertEquals(
            listOf("keys due for replacement", "a recovery drill is due", "2 file(s) still use classical locks"),
            AppRules.reviewReasons(report(keysDue = listOf("id-Ana"), drillDue = true, classical = 2)),
        )
    }

    @Test fun noDrillReminderBeforeRecoveryIsSetUp() {
        assertTrue(AppRules.reviewReasons(report(recovery = false, drillDue = true)).isEmpty())
    }
}
