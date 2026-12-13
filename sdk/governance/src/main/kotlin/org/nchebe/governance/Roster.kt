package org.nchebe.governance

import org.nchebe.crypto.age.HybridRecipient
import org.nchebe.crypto.encoding.CanonicalReader
import org.nchebe.crypto.encoding.CanonicalWriter
import org.nchebe.crypto.sign.HybridPublicKey
import org.nchebe.crypto.sign.HybridSignature
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.HybridVerifier
import org.nchebe.crypto.sign.PublicKeyRef
import org.nchebe.crypto.sign.SignatureAlgorithm
import java.security.MessageDigest

/** One person in the organization, as everyone's phone records them. */
data class Member(
    /** Stable random id assigned at onboarding (survives key replacement). */
    val id: String,
    val displayName: String,
    /** Their post-quantum age recipient (`age1pq1…`): files are sealed to this. */
    val ageRecipient: String,
    /** Their hybrid (ECDSA P-256 + ML-DSA) signing key: approvals are checked against this. */
    val signingKey: HybridPublicKey,
    /** When these keys were created (epoch seconds): drives the "keys due for replacement" view. */
    val keyCreatedAt: Long,
    /** Holds one emergency-recovery share. */
    val isRecoveryTrustee: Boolean,
    /** Whether the member's phone keeps the signing keys in secure hardware (as reported by their phone). */
    val hardwareBacked: Boolean,
) {
    init {
        require(id.isNotBlank() && displayName.isNotBlank())
        HybridRecipient.parse(ageRecipient) // only post-quantum recipients can join
    }

    internal fun write(w: CanonicalWriter) {
        w.string(id).string(displayName).string(ageRecipient)
        writeKey(w, signingKey)
        w.long(keyCreatedAt).bool(isRecoveryTrustee).bool(hardwareBacked)
    }

    /** The member card shown as a QR code during in-person onboarding. */
    fun encodeCard(): String = CARD_PREFIX + java.util.Base64.getUrlEncoder().withoutPadding()
        .encodeToString(CanonicalWriter("nchebe-member-card", 1).also { write(it) }.toByteArray())

    companion object {
        const val CARD_PREFIX = "nchebe-member1:"

        fun decodeCard(s: String): Member {
            require(s.startsWith(CARD_PREFIX)) { "not an Nchebe member card" }
            val r = CanonicalReader(java.util.Base64.getUrlDecoder().decode(s.trim().removePrefix(CARD_PREFIX)), "nchebe-member-card", 1)
            return read(r).also { r.end() }
        }

        internal fun read(r: CanonicalReader) = Member(
            id = r.string(), displayName = r.string(), ageRecipient = r.string(),
            signingKey = readKey(r), keyCreatedAt = r.long(),
            isRecoveryTrustee = r.bool(), hardwareBacked = r.bool(),
        )
    }
}

/**
 * The body of one roster change. Every change names the previous roster's hash, so the history
 * is a hash chain: nobody can quietly rewrite who belonged, or when.
 */
class RosterChange(
    val orgId: String,
    val epoch: Long,
    val prevHash: ByteArray,
    val add: List<Member> = emptyList(),
    /** Key replacement or profile updates for existing members (same id, new keys). */
    val update: List<Member> = emptyList(),
    val remove: List<String> = emptyList(),
    val policy: SecurityPolicy? = null,
    /** The organization's emergency-recovery recipient (`age1pq1…`), whose seed is split among trustees. */
    val recoveryRecipient: String? = null,
    val createdAt: Long,
    val note: String = "",
) {
    fun encode(): ByteArray = CanonicalWriter(MAGIC, 1).apply {
        string(orgId); long(epoch); bytes(prevHash)
        list(add) { it.write(this) }
        list(update) { it.write(this) }
        list(remove) { string(it) }
        optional(policy) { it.write(this) }
        optional(recoveryRecipient) { string(it) }
        long(createdAt); string(note)
    }.toByteArray()

    fun hash(): ByteArray = MessageDigest.getInstance("SHA-256").digest(encode())

    companion object {
        const val MAGIC = "nchebe-roster-change"
        const val SIGNING_DOMAIN = "roster-change"
        val GENESIS_PREV = ByteArray(32)

        fun decode(bytes: ByteArray): RosterChange {
            val r = CanonicalReader(bytes, MAGIC, 1)
            return RosterChange(
                orgId = r.string(), epoch = r.long(), prevHash = r.bytes(),
                add = r.list { Member.read(this) },
                update = r.list { Member.read(this) },
                remove = r.list { string() },
                policy = r.optional { SecurityPolicy.read(this) },
                recoveryRecipient = r.optional { string() },
                createdAt = r.long(), note = r.string(),
            ).also { r.end() }
        }
    }
}

class Approval(val memberId: String, val signature: HybridSignature)

/** A change plus the approvals collected for it (typically over QR, in person). */
class SignedRosterChange(val change: RosterChange, val approvals: List<Approval>) {
    fun encode(): ByteArray = CanonicalWriter("nchebe-signed-roster-change", 1).apply {
        bytes(change.encode())
        list(approvals) { a -> string(a.memberId); bytes(a.signature.classical); bytes(a.signature.postQuantum) }
    }.toByteArray()

    fun withApproval(memberId: String, signer: HybridSigner) =
        SignedRosterChange(change, approvals + Approval(memberId, signer.sign(RosterChange.SIGNING_DOMAIN, change.encode())))

    companion object {
        fun decode(bytes: ByteArray): SignedRosterChange {
            val r = CanonicalReader(bytes, "nchebe-signed-roster-change", 1)
            val change = RosterChange.decode(r.bytes())
            val approvals = r.list { Approval(string(), HybridSignature(bytes(), bytes())) }
            r.end()
            return SignedRosterChange(change, approvals)
        }
    }
}

class RosterException(message: String) : Exception(message)

/**
 * The organization's current membership, derived by replaying signed changes from genesis.
 * Every phone replays the same chain and must reach the same [headHash]; there is no server
 * holding the truth. The organization's phones are the system.
 */
class Roster private constructor(
    val orgId: String,
    val epoch: Long,
    val headHash: ByteArray,
    val members: Map<String, Member>,
    val policy: SecurityPolicy,
    val recoveryRecipient: String?,
) {
    /** Approvals a change needs: the policy's count, capped by how many members remain to give them. */
    fun requiredApprovals(change: RosterChange): Int {
        val remaining = members.keys.count { it !in change.remove }
        return minOf(policy.membershipApprovals, remaining).coerceAtLeast(1)
    }

    /** Validates [signed] against this roster and returns the next roster, or throws. */
    fun apply(signed: SignedRosterChange): Roster {
        val c = signed.change
        if (c.orgId != orgId) throw RosterException("change is for a different organization")
        if (c.epoch != epoch + 1) throw RosterException("expected epoch ${epoch + 1}, got ${c.epoch}")
        if (!c.prevHash.contentEquals(headHash)) throw RosterException("change does not extend the current history")

        val body = c.encode()
        // Approvals: distinct current members, not being removed, with valid hybrid signatures.
        fun signedBy(id: String, key: HybridPublicKey) = signed.approvals.any {
            it.memberId == id && HybridVerifier.verify(RosterChange.SIGNING_DOMAIN, body, key, it.signature)
        }
        val approvers = members.values.count { m -> m.id !in c.remove && signedBy(m.id, m.signingKey) }
        val needed = requiredApprovals(c)
        if (approvers < needed) throw RosterException("needs $needed approvals, has $approvers")

        // Proof of possession: every new or replaced key must itself have signed the change.
        for (m in c.add + c.update) {
            if (!signedBy(m.id, m.signingKey)) throw RosterException("${m.displayName}'s new key has not signed the change")
        }
        return next(c)
    }

    private fun next(c: RosterChange): Roster {
        val ms = members.toMutableMap()
        for (id in c.remove) ms.remove(id) ?: throw RosterException("unknown member $id")
        for (m in c.add) {
            if (m.id in ms) throw RosterException("member ${m.id} already exists")
            ms[m.id] = m
        }
        for (m in c.update) {
            if (m.id !in ms) throw RosterException("unknown member ${m.id}")
            ms[m.id] = m
        }
        if (ms.isEmpty()) throw RosterException("an organization can't have no members")
        val newPolicy = c.policy ?: policy
        val v = SecurityPolicy.violations(newPolicy)
        if (v.isNotEmpty()) throw RosterException("policy below safe minimums: ${v.first()}")
        c.recoveryRecipient?.let { HybridRecipient.parse(it) }
        return Roster(orgId, c.epoch, c.hash(), ms, newPolicy, c.recoveryRecipient ?: recoveryRecipient)
    }

    /** Who a file should be sealed to: every current member, plus the recovery key. */
    fun sealingRecipients(): List<String> = members.values.map { it.ageRecipient } + listOfNotNull(recoveryRecipient)

    fun hashHex(): String = headHash.joinToString("") { "%02x".format(it) }

    companion object {
        /**
         * Replays a full history. Genesis (epoch 0) is self-signed by its founding members:
         * every founder must sign it with their own key.
         */
        fun replay(history: List<SignedRosterChange>): Roster {
            require(history.isNotEmpty()) { "empty history" }
            val g = history.first()
            val c = g.change
            if (c.epoch != 0L || !c.prevHash.contentEquals(RosterChange.GENESIS_PREV)) throw RosterException("invalid genesis")
            if (c.add.isEmpty() || c.remove.isNotEmpty() || c.update.isNotEmpty()) throw RosterException("invalid genesis")
            val empty = Roster(c.orgId, -1, RosterChange.GENESIS_PREV, emptyMap(), c.policy ?: SecurityPolicy.DEFAULT, null)
            val body = c.encode()
            for (m in c.add) {
                val ok = g.approvals.any { it.memberId == m.id && HybridVerifier.verify(RosterChange.SIGNING_DOMAIN, body, m.signingKey, it.signature) }
                if (!ok) throw RosterException("founder ${m.displayName} has not signed genesis")
            }
            var r = empty.next(c)
            for (s in history.drop(1)) r = r.apply(s)
            return r
        }
    }
}

// ------------------------------------------------------------------ key encoding helpers

internal fun writeKey(w: CanonicalWriter, k: HybridPublicKey) {
    w.string(k.classical.algorithm.id).bytes(k.classical.encoded)
    w.string(k.postQuantum.algorithm.id).bytes(k.postQuantum.encoded)
}

internal fun readKey(r: CanonicalReader) = HybridPublicKey(
    PublicKeyRef(SignatureAlgorithm.fromId(r.string()), r.bytes()),
    PublicKeyRef(SignatureAlgorithm.fromId(r.string()), r.bytes()),
)
