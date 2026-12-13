package org.nchebe.app.data

import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter
import org.nchebe.governance.SignedRosterChange
import java.util.Base64

/** This phone's own member id and name. */
data class Profile(val memberId: String, val displayName: String) {
    fun encode() = CanonicalWriter("nchebe-profile", 1).string(memberId).string(displayName).toByteArray()

    companion object {
        fun decode(b: ByteArray) = CanonicalReader(b, "nchebe-profile", 1).run { Profile(string(), string()).also { end() } }
    }
}

/** Local, per-phone settings. */
data class Settings(val lastDrillAt: Long? = null, val verifiedMemberIds: Set<String> = emptySet()) {
    fun encode() = CanonicalWriter("nchebe-settings", 1)
        .optional(lastDrillAt) { long(it) }
        .list(verifiedMemberIds.sorted()) { string(it) }
        .toByteArray()

    companion object {
        fun decode(b: ByteArray) = CanonicalReader(b, "nchebe-settings", 1).run {
            Settings(optional { long() }, list { string() }.toSet()).also { end() }
        }
    }
}

/**
 * Local activity log: security events recorded on this phone only. There is no central
 * surveillance: nothing is sent anywhere.
 */
data class ActivityEvent(val at: Long, val text: String)

object ActivityCodec {
    fun encode(events: List<ActivityEvent>) =
        CanonicalWriter("nchebe-activity", 1).list(events) { long(it.at); string(it.text) }.toByteArray()

    fun decode(b: ByteArray) = CanonicalReader(b, "nchebe-activity", 1).run {
        list { ActivityEvent(long(), string()) }.also { end() }
    }
}

/** Text forms exchanged between phones (as multi-part QR, or pasted). */
object Exchange {
    const val CHANGE_PREFIX = "nchebe-change1:"
    const val HISTORY_PREFIX = "nchebe-history1:"
    private val enc = Base64.getUrlEncoder().withoutPadding()
    private val dec = Base64.getUrlDecoder()

    fun encodeChange(c: SignedRosterChange) = CHANGE_PREFIX + enc.encodeToString(c.encode())
    fun decodeChange(s: String): SignedRosterChange {
        require(s.trim().startsWith(CHANGE_PREFIX)) { "not an Nchebe roster change" }
        return SignedRosterChange.decode(dec.decode(s.trim().removePrefix(CHANGE_PREFIX)))
    }

    fun encodeHistory(h: List<SignedRosterChange>) =
        HISTORY_PREFIX + enc.encodeToString(CanonicalWriter("nchebe-history", 1).list(h) { bytes(it.encode()) }.toByteArray())

    fun decodeHistory(s: String): List<SignedRosterChange> {
        require(s.trim().startsWith(HISTORY_PREFIX)) { "not an Nchebe roster history" }
        val r = CanonicalReader(dec.decode(s.trim().removePrefix(HISTORY_PREFIX)), "nchebe-history", 1)
        return r.list { SignedRosterChange.decode(bytes()) }.also { r.end() }
    }

    fun encodeHistoryBytes(h: List<SignedRosterChange>) = dec.decode(encodeHistory(h).removePrefix(HISTORY_PREFIX))
    fun decodeHistoryBytes(b: ByteArray) = decodeHistory(HISTORY_PREFIX + enc.encodeToString(b))
}
