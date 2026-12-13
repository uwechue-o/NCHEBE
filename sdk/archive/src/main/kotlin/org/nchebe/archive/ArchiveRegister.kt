package org.nchebe.archive

import org.nchebe.crypto.age.HeaderInfo
import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter

/** Why a file was renewed. */
enum class RenewalKind {
    /** Same file key, header re-wrapped for new recipients (~1.2 KB per person, any file size). */
    HEADER_ONLY,

    /** Decrypted and re-sealed under a fresh file key. */
    FULL_REENCRYPTION,
}

data class RenewalRecord(
    val at: Long,
    val kind: RenewalKind,
    val lockMethods: List<String>,
    val rosterEpoch: Long,
    val approvedBy: String,
)

/**
 * One kept file, as the organization's register records it. All of this is readable from the
 * file's plain-text header or from Nchebe's own records: nothing here requires decryption.
 */
data class ArchiveEntry(
    val fileId: String,
    val displayName: String,
    /** age stanza types from the header, e.g. `mlkem768x25519` or `X25519`. */
    val lockMethods: List<String>,
    /** Member ids (or `recovery`) the file is sealed to. Empty when imported and unknown. */
    val sealedTo: List<String>,
    /** Roster epoch at sealing time: who could open it then. */
    val rosterEpoch: Long,
    val sealedAt: Long,
    val renewals: List<RenewalRecord> = emptyList(),
    /** Whether the file has a hybrid-signed manifest. */
    val hasManifest: Boolean = false,
) {
    val lastProtectedAt: Long get() = renewals.maxOfOrNull { it.at } ?: sealedAt

    companion object {
        fun fromHeader(fileId: String, name: String, info: HeaderInfo, sealedTo: List<String>, rosterEpoch: Long, now: Long) =
            ArchiveEntry(fileId, name, info.stanzaTypes.distinct(), sealedTo, rosterEpoch, now)
    }
}

/**
 * The register of every kept file. The app stores it sealed (as an age file) to the current
 * roster, so only members can read it.
 */
class ArchiveRegister(entries: List<ArchiveEntry> = emptyList()) {
    private val byId = LinkedHashMap<String, ArchiveEntry>().apply { entries.forEach { put(it.fileId, it) } }
    val entries: List<ArchiveEntry> get() = byId.values.toList()

    fun upsert(e: ArchiveEntry) { byId[e.fileId] = e }
    operator fun get(id: String) = byId[id]

    fun recordRenewal(fileId: String, record: RenewalRecord, newSealedTo: List<String>) {
        val e = byId[fileId] ?: throw IllegalArgumentException("unknown file $fileId")
        byId[fileId] = e.copy(
            lockMethods = record.lockMethods,
            sealedTo = newSealedTo,
            rosterEpoch = record.rosterEpoch,
            renewals = e.renewals + record,
        )
    }

    fun encode(): ByteArray = CanonicalWriter(MAGIC, 1).list(entries) { e ->
        string(e.fileId); string(e.displayName)
        list(e.lockMethods) { string(it) }
        list(e.sealedTo) { string(it) }
        long(e.rosterEpoch); long(e.sealedAt)
        list(e.renewals) { r ->
            long(r.at); string(r.kind.name); list(r.lockMethods) { string(it) }; long(r.rosterEpoch); string(r.approvedBy)
        }
        bool(e.hasManifest)
    }.toByteArray()

    companion object {
        const val MAGIC = "nchebe-archive-register"

        fun decode(bytes: ByteArray): ArchiveRegister {
            val r = CanonicalReader(bytes, MAGIC, 1)
            val list = r.list {
                ArchiveEntry(
                    fileId = string(), displayName = string(),
                    lockMethods = list { string() }, sealedTo = list { string() },
                    rosterEpoch = long(), sealedAt = long(),
                    renewals = list {
                        RenewalRecord(long(), RenewalKind.valueOf(string()), list { string() }, long(), string())
                    },
                    hasManifest = bool(),
                )
            }
            r.end()
            return ArchiveRegister(list)
        }
    }
}
