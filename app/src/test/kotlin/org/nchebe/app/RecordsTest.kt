package org.nchebe.app

import org.nchebe.app.data.ActivityCodec
import org.nchebe.app.data.ActivityEvent
import org.nchebe.app.data.Profile
import org.nchebe.app.data.Settings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** The small records each phone keeps about itself survive being saved and loaded. */
class RecordsTest {
    @Test fun profileRoundTripsIncludingNonAsciiNames() {
        val p = Profile("0123456789abcdef", "Ngozi Ọkafọr 🙂")
        assertEquals(p, Profile.decode(p.encode()))
    }

    @Test fun settingsRoundTripWithAndWithoutADrill() {
        assertEquals(Settings(), Settings.decode(Settings().encode()))
        val s = Settings(lastDrillAt = 1_800_000_123, verifiedMemberIds = setOf("b", "a", "c"))
        assertEquals(s, Settings.decode(s.encode()))
    }

    @Test fun settingsEncodingDoesNotDependOnSetOrder() {
        val a = Settings(verifiedMemberIds = linkedSetOf("a", "b", "c")).encode()
        val b = Settings(verifiedMemberIds = linkedSetOf("c", "a", "b")).encode()
        assertEquals(a.toList(), b.toList())
    }

    @Test fun activityLogRoundTrips() {
        val events = listOf(ActivityEvent(1, "Created this phone's keys"), ActivityEvent(2, "Sealed 1 file(s) for 3 recipient(s)"))
        assertEquals(events, ActivityCodec.decode(ActivityCodec.encode(events)))
        assertEquals(emptyList(), ActivityCodec.decode(ActivityCodec.encode(emptyList())))
    }

    @Test fun aRecordOfOneTypeIsNotAcceptedAsAnother() {
        val profile = Profile("id", "Amara").encode()
        assertFails { Settings.decode(profile) }
        assertFails { ActivityCodec.decode(profile) }
    }

    @Test fun truncatedOrExtendedRecordsAreRefused() {
        val b = Profile("id", "Amara").encode()
        assertFails { Profile.decode(b.copyOf(b.size - 1)) }
        assertFails { Profile.decode(b + 0) }
    }
}
