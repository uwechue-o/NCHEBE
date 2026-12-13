package org.nchebe.archive

import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.Identity
import org.nchebe.crypto.age.Recipient
import org.nchebe.governance.Roster
import org.nchebe.governance.SecurityPolicy
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

data class RenewalAction(val entry: ArchiveEntry, val kind: RenewalKind, val reason: String)

/**
 * Coordinated, organization-wide renewal planning: which kept files need re-protecting, and how.
 *
 * Honest limit: renewal can't protect copies someone already collected under an older lock.
 * It guards the kept archive from now on, so the most sensitive records should be sealed
 * post-quantum from day one, and old keys destroyed once renewal is confirmed.
 */
object RenewalPlanner {
    fun plan(register: ArchiveRegister, roster: Roster, removedMemberIds: Set<String> = emptySet(), compromisedMemberIds: Set<String> = emptySet()): List<RenewalAction> {
        val current = roster.members.keys + "recovery"
        val policy = roster.policy
        return register.entries.mapNotNull { e ->
            when {
                // Someone left or a key leaked: they may hold the old file key, so the contents get a new one.
                e.sealedTo.any { it in compromisedMemberIds } ->
                    RenewalAction(e, RenewalKind.FULL_REENCRYPTION, "A key that could open this file may be compromised.")
                e.sealedTo.any { it in removedMemberIds || it !in current } && e.sealedTo.isNotEmpty() ->
                    RenewalAction(e, RenewalKind.FULL_REENCRYPTION, "A former member could open this file.")
                // A classical lock that may have been copied: re-seal under a fresh file key.
                e.lockMethods.any { it !in SecurityPolicy.POST_QUANTUM_METHODS } ->
                    RenewalAction(e, RenewalKind.FULL_REENCRYPTION, "Protected only by a classical lock.")
                e.lockMethods.any { it !in policy.approvedLockMethods } ->
                    RenewalAction(e, RenewalKind.HEADER_ONLY, "Uses a lock method the organization no longer approves.")
                // Routine: current members are missing (new member or replaced key). No untrusted party saw the file key.
                !e.sealedTo.containsAll(roster.members.keys) ->
                    RenewalAction(e, RenewalKind.HEADER_ONLY, "Not yet sealed to every current member.")
                else -> null
            }
        }
    }

    /**
     * The safe renewal order: decrypt → re-seal → verify the new copy opens → replace →
     * record. The caller destroys old keys only after every file sealed to them is renewed.
     * Returns false (leaving [file] untouched) if verification fails.
     */
    fun renewFile(
        file: File,
        kind: RenewalKind,
        identities: List<Identity>,
        newRecipients: List<Recipient>,
        verifyWith: List<Identity>,
    ): Boolean {
        val tmp = File(file.parentFile, file.name + ".renewing")
        try {
            file.inputStream().buffered().use { input ->
                tmp.outputStream().buffered().use { out ->
                    when (kind) {
                        RenewalKind.HEADER_ONLY -> Age.rewrapHeader(input, identities, newRecipients, out)
                        RenewalKind.FULL_REENCRYPTION -> Age.reencrypt(input, identities, newRecipients, out)
                    }
                }
            }
            // Verify the new copy opens completely before replacing anything.
            tmp.inputStream().buffered().use { Age.decryptingStream(it, verifyWith).use { s -> s.copyTo(NullSink) } }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            return true
        } catch (_: Exception) {
            tmp.delete()
            return false
        }
    }

    private object NullSink : java.io.OutputStream() {
        override fun write(b: Int) {}
        override fun write(b: ByteArray, off: Int, len: Int) {}
    }

    /** In-memory variant, convenient for small records and tests. */
    fun renewBytes(sealed: ByteArray, kind: RenewalKind, identities: List<Identity>, newRecipients: List<Recipient>): ByteArray {
        val out = ByteArrayOutputStream()
        when (kind) {
            RenewalKind.HEADER_ONLY -> Age.rewrapHeader(sealed.inputStream(), identities, newRecipients, out)
            RenewalKind.FULL_REENCRYPTION -> Age.reencrypt(sealed.inputStream(), identities, newRecipients, out)
        }
        return out.toByteArray()
    }
}
