package org.nchebe.app.data

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.nchebe.app.security.DeviceSigners
import org.nchebe.app.security.KeystoreProtection
import org.nchebe.archive.ArchiveEntry
import org.nchebe.archive.ArchiveRegister
import org.nchebe.archive.ReadinessReport
import org.nchebe.archive.RenewalAction
import org.nchebe.archive.RenewalPlanner
import org.nchebe.archive.RenewalRecord
import org.nchebe.archive.SignedManifest
import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.age.HybridRecipient
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.governance.Member
import org.nchebe.governance.Recovery
import org.nchebe.governance.Roster
import org.nchebe.governance.RosterChange
import org.nchebe.governance.SecurityPolicy
import org.nchebe.governance.Shamir
import org.nchebe.governance.SignedRosterChange
import org.nchebe.lab.QuantumLab
import java.io.File
import java.security.SecureRandom

/**
 * Everything the app does, over the Nchebe Open SDK. All work runs off the main thread.
 * There is no network code: the organization's phones are the system.
 */
class NchebeRepository(private val context: Context) {
    private val store = LocalStore(context)
    private val protection = KeystoreProtection(context)
    private val signers = DeviceSigners(store, protection)

    /** Unlocked state, held in memory only while the app runs. */
    class Session(val identity: HybridIdentity, val signer: HybridSigner, val profile: Profile)

    private var session: Session? = null

    val isOnboarded: Boolean get() = store.file(LocalStore.IDENTITY_SEED).exists() && store.file(LocalStore.PROFILE).exists()

    val securityLevel get() = protection.securityLevel

    private fun now() = System.currentTimeMillis() / 1000

    // ------------------------------------------------------------------ identity

    suspend fun onboard(displayName: String): Session = withContext(Dispatchers.IO) {
        val identity = HybridIdentity.generate()
        val seed = identity.seedBytes()
        try {
            store.writeBytes(LocalStore.IDENTITY_SEED, protection.wrap(seed, SEED_AAD))
        } finally {
            seed.fill(0)
        }
        val signer = signers.loadOrCreate()
        val id = ByteArray(16).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }
        val profile = Profile(id, displayName.trim())
        store.writeSealed(LocalStore.PROFILE, profile.encode(), identity)
        Session(identity, signer, profile).also { session = it; log("Created this phone's keys") }
    }

    suspend fun unlock(): Session = withContext(Dispatchers.IO) {
        session ?: run {
            val seed = protection.unwrap(requireNotNull(store.readBytes(LocalStore.IDENTITY_SEED)), SEED_AAD)
            val identity = try { HybridIdentity.fromSeed(seed) } finally { seed.fill(0) }
            val profile = Profile.decode(requireNotNull(store.readSealed(LocalStore.PROFILE, identity)))
            Session(identity, signers.loadOrCreate(), profile).also { session = it }
        }
    }

    private fun s() = checkNotNull(session) { "locked" }

    fun myMember(keyCreatedAt: Long = now()): Member {
        val s = s()
        roster()?.members?.get(s.profile.memberId)?.let { return it }
        return Member(
            id = s.profile.memberId, displayName = s.profile.displayName,
            ageRecipient = s.identity.recipient.encode(), signingKey = s.signer.publicKey,
            keyCreatedAt = keyCreatedAt, isRecoveryTrustee = true, hardwareBacked = s.signer.hardwareBacked,
        )
    }

    // ------------------------------------------------------------------ roster

    fun history(): List<SignedRosterChange> =
        store.readSealed(LocalStore.HISTORY, s().identity)?.let { Exchange.decodeHistoryBytes(it) } ?: emptyList()

    private fun saveHistory(h: List<SignedRosterChange>) =
        store.writeSealed(LocalStore.HISTORY, Exchange.encodeHistoryBytes(h), s().identity)

    fun roster(): Roster? = history().takeIf { it.isNotEmpty() }?.let { Roster.replay(it) }

    suspend fun createOrganization(orgName: String) = withContext(Dispatchers.IO) {
        val me = myMember()
        val orgId = orgName.trim().lowercase().replace(Regex("[^a-z0-9]+"), "-") + "-" + me.id.take(8)
        val genesis = SignedRosterChange(
            RosterChange(orgId, 0, RosterChange.GENESIS_PREV, add = listOf(me), policy = SecurityPolicy.DEFAULT, createdAt = now(), note = orgName.trim()),
            emptyList(),
        ).withApproval(me.id, s().signer)
        Roster.replay(listOf(genesis)) // validate before saving
        saveHistory(listOf(genesis))
        verify(me.id)
        log("Created organization \"${orgName.trim()}\"")
    }

    /** Joins an organization from the history a current member showed us, once it includes us. */
    suspend fun joinWithHistory(text: String) = withContext(Dispatchers.IO) {
        val h = Exchange.decodeHistory(text)
        val r = Roster.replay(h)
        require(s().profile.memberId in r.members) { "This history doesn't include you yet." }
        saveHistory(h)
        r.members.keys.forEach { verify(it) } // received in person, from a verified member
        log("Joined organization (epoch ${r.epoch})")
    }

    fun exportHistory(): String = Exchange.encodeHistory(history())

    /** Pending change awaiting more approvals (shown as QR to the next approver). */
    fun pending(): SignedRosterChange? =
        store.readSealed(LocalStore.PENDING, s().identity)?.let { SignedRosterChange.decode(it) }

    private fun savePending(c: SignedRosterChange?) =
        if (c == null) store.delete(LocalStore.PENDING) else store.writeSealed(LocalStore.PENDING, c.encode(), s().identity)

    /** Signs and applies [change] if this phone's approval is enough; otherwise keeps it pending. */
    private fun propose(change: RosterChange): ProposalResult {
        val signed = SignedRosterChange(change, emptyList()).withApproval(s().profile.memberId, s().signer)
        return tryApply(signed)
    }

    private fun tryApply(signed: SignedRosterChange): ProposalResult {
        val r = checkNotNull(roster()) { "no organization yet" }
        return try {
            r.apply(signed)
            saveHistory(history() + signed)
            savePending(null)
            log("Applied roster change ${signed.change.epoch}: ${signed.change.note}")
            ProposalResult.Applied
        } catch (e: Exception) {
            savePending(signed)
            ProposalResult.NeedsApprovals(r.requiredApprovals(signed.change), e.message ?: "")
        }
    }

    sealed interface ProposalResult {
        data object Applied : ProposalResult
        data class NeedsApprovals(val required: Int, val reason: String) : ProposalResult
    }

    suspend fun proposeAddMember(card: String): ProposalResult = withContext(Dispatchers.IO) {
        val m = Member.decodeCard(card)
        val r = checkNotNull(roster())
        verify(m.id) // the card was scanned in person
        propose(RosterChange(r.orgId, r.epoch + 1, r.headHash, add = listOf(m), createdAt = now(), note = "Add ${m.displayName}"))
    }

    suspend fun proposeRemoveMember(memberId: String): ProposalResult = withContext(Dispatchers.IO) {
        val r = checkNotNull(roster())
        val name = r.members[memberId]?.displayName ?: memberId
        propose(RosterChange(r.orgId, r.epoch + 1, r.headHash, remove = listOf(memberId), createdAt = now(), note = "Remove $name"))
    }

    suspend fun proposePolicy(p: SecurityPolicy): ProposalResult = withContext(Dispatchers.IO) {
        val v = SecurityPolicy.violations(p)
        require(v.isEmpty()) { v.first() }
        val r = checkNotNull(roster())
        propose(RosterChange(r.orgId, r.epoch + 1, r.headHash, policy = p, createdAt = now(), note = "Update security policy"))
    }

    /**
     * Adds this phone's approval to a change shown by another member, and returns it to show
     * back. A joining member signs too: that proves they hold the key on their card.
     */
    suspend fun approve(text: String): String = withContext(Dispatchers.IO) {
        val signed = Exchange.decodeChange(text).withApproval(s().profile.memberId, s().signer)
        log("Approved roster change: ${signed.change.note}")
        Exchange.encodeChange(signed)
    }

    /** Merges approvals returned by another phone into our pending change and applies it if complete. */
    suspend fun importApprovals(text: String): ProposalResult = withContext(Dispatchers.IO) {
        val incoming = Exchange.decodeChange(text)
        val mine = pending()
        val merged = if (mine != null && mine.change.hash().contentEquals(incoming.change.hash())) {
            SignedRosterChange(mine.change, (mine.approvals + incoming.approvals).distinctBy { it.memberId + it.signature.postQuantum.contentHashCode() })
        } else incoming
        tryApply(merged)
    }

    fun pendingText(): String? = pending()?.let { Exchange.encodeChange(it) }

    // ------------------------------------------------------------------ vault

    private fun sealingRecipients(): List<HybridRecipient> =
        (roster()?.sealingRecipients() ?: listOf(s().identity.recipient.encode())).map { HybridRecipient.parse(it) }

    fun register(): ArchiveRegister =
        store.readSealed(LocalStore.REGISTER, s().identity)?.let { ArchiveRegister.decode(it) } ?: ArchiveRegister()

    private fun saveRegister(r: ArchiveRegister) = store.writeSealed(LocalStore.REGISTER, r.encode(), s().identity)

    /** Seals shared or picked documents into the vault for the whole team, streaming in constant memory. */
    suspend fun seal(uris: List<Uri>, resolver: ContentResolver): Int = withContext(Dispatchers.IO) {
        val roster = roster()
        val recipients = sealingRecipients()
        val reg = register()
        var count = 0
        for (uri in uris) {
            val name = displayName(resolver, uri)
            val fileId = ByteArray(12).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }
            val target = File(store.vaultDir, "$fileId.age")
            resolver.openInputStream(uri)!!.use { input ->
                target.outputStream().buffered().use { out -> Age.encryptingStream(out, recipients).use { input.copyTo(it) } }
            }
            var hasManifest = false
            if (roster?.policy?.requireSignedManifests == true) {
                resolver.openInputStream(uri)!!.use { input ->
                    val m = SignedManifest.create(input, name, s().profile.memberId, s().signer, now())
                    File(store.manifestDir, "$fileId.manifest").writeBytes(m.encode())
                    hasManifest = true
                }
            }
            val info = target.inputStream().buffered().use { Age.inspect(it) }
            val sealedTo = roster?.members?.keys?.toList()?.plus(listOfNotNull(roster.recoveryRecipient?.let { "recovery" }))
                ?: listOf(s().profile.memberId)
            reg.upsert(ArchiveEntry.fromHeader(fileId, name, info, sealedTo, roster?.epoch ?: 0, now()).copy(hasManifest = hasManifest))
            count++
        }
        saveRegister(reg)
        log("Sealed $count file(s) for ${recipients.size} recipient(s)")
        count
    }

    /** Imports an age file sealed elsewhere (age, AgePony): reads its lock method from the header only. */
    suspend fun importSealed(uri: Uri, resolver: ContentResolver) = withContext(Dispatchers.IO) {
        val fileId = ByteArray(12).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }
        val target = File(store.vaultDir, "$fileId.age")
        resolver.openInputStream(uri)!!.use { input -> target.outputStream().use { input.copyTo(it) } }
        val info = target.inputStream().buffered().use { Age.inspect(it) }
        val reg = register()
        reg.upsert(ArchiveEntry.fromHeader(fileId, displayName(resolver, uri), info, emptyList(), roster()?.epoch ?: 0, now()))
        saveRegister(reg)
        log("Imported a sealed file (${info.lockMethods.joinToString()})")
    }

    /** Decrypts to a short-lived cache copy and returns a content Uri to view it in another app. */
    suspend fun open(fileId: String): Uri = withContext(Dispatchers.IO) {
        val entry = requireNotNull(register()[fileId])
        val out = File(store.openedDir, entry.displayName.replace(Regex("[/\\\\]"), "_"))
        try {
            File(store.vaultDir, "$fileId.age").inputStream().buffered().use { input ->
                Age.decryptingStream(input, listOf(s().identity)).use { plain -> out.outputStream().use { plain.copyTo(it) } }
            }
        } catch (e: Exception) {
            out.delete() // never leave a partial plaintext behind
            throw e
        }
        FileProvider.getUriForFile(context, "${context.packageName}.files", out)
    }

    /** The sealed file itself, to send: it opens with age or AgePony for any recipient. */
    suspend fun exportSealed(fileId: String): Uri = withContext(Dispatchers.IO) {
        val entry = requireNotNull(register()[fileId])
        val out = File(store.exportDir, entry.displayName.replace(Regex("[/\\\\]"), "_") + ".age")
        File(store.vaultDir, "$fileId.age").copyTo(out, overwrite = true)
        FileProvider.getUriForFile(context, "${context.packageName}.files", out)
    }

    // ------------------------------------------------------------------ readiness & renewal

    fun settings(): Settings = store.readSealed(LocalStore.SETTINGS, s().identity)?.let { Settings.decode(it) } ?: Settings()
    private fun saveSettings(x: Settings) = store.writeSealed(LocalStore.SETTINGS, x.encode(), s().identity)
    private fun verify(memberId: String) = saveSettings(settings().let { it.copy(verifiedMemberIds = it.verifiedMemberIds + memberId) })

    suspend fun readiness(): ReadinessReport? = withContext(Dispatchers.IO) {
        val r = roster() ?: return@withContext null
        val st = settings()
        ReadinessReport.compute(register(), r, now(), st.lastDrillAt, st.verifiedMemberIds)
    }

    suspend fun renewalPlan(): List<RenewalAction> = withContext(Dispatchers.IO) {
        val r = roster() ?: return@withContext emptyList()
        RenewalPlanner.plan(register(), r)
    }

    /** Renews every planned file in the safe order, recording each renewal in the register. */
    suspend fun renewAll(): Int = withContext(Dispatchers.IO) {
        val r = checkNotNull(roster())
        val reg = register()
        val recipients = sealingRecipients()
        var renewed = 0
        for (a in RenewalPlanner.plan(reg, r)) {
            val f = File(store.vaultDir, "${a.entry.fileId}.age")
            if (RenewalPlanner.renewFile(f, a.kind, listOf(s().identity), recipients, listOf(s().identity))) {
                val info = f.inputStream().buffered().use { Age.inspect(it) }
                reg.recordRenewal(
                    a.entry.fileId,
                    RenewalRecord(now(), a.kind, info.lockMethods.toList(), r.epoch, s().profile.memberId),
                    r.members.keys.toList() + listOfNotNull(r.recoveryRecipient?.let { "recovery" }),
                )
                renewed++
            }
        }
        saveRegister(reg)
        log("Renewed $renewed file(s)")
        renewed
    }

    // ------------------------------------------------------------------ recovery

    /**
     * Creates the organization's recovery key and proposes it as a roster change. Returns the
     * shares, to hand to trustees in person (one each). They are never stored on this phone.
     */
    suspend fun createRecovery(): Pair<List<String>, ProposalResult> = withContext(Dispatchers.IO) {
        val r = checkNotNull(roster())
        val setup = Recovery.createRecoveryKey(r.policy)
        val result = propose(
            RosterChange(r.orgId, r.epoch + 1, r.headHash, recoveryRecipient = setup.recipient.encode(), createdAt = now(), note = "Set up emergency recovery"),
        )
        setup.shares.map { it.encode() }.also { setup.shares.forEach(Shamir.Share::destroy) } to result
    }

    /** Practises recovery: checks the shares rebuild the organization's key, then erases it. */
    suspend fun drill(shares: List<String>): Boolean = withContext(Dispatchers.IO) {
        val r = checkNotNull(roster())
        val expected = HybridRecipient.parse(checkNotNull(r.recoveryRecipient) { "recovery isn't set up yet" })
        val ok = Recovery.drill(shares.map { Shamir.Share.decode(it.trim()) }, expected)
        if (ok) saveSettings(settings().copy(lastDrillAt = now()))
        log(if (ok) "Recovery drill succeeded" else "Recovery drill failed")
        ok
    }

    // ------------------------------------------------------------------ Quantum lab

    suspend fun runLab(progress: (Int, Int) -> Unit): QuantumLab.Result = withContext(Dispatchers.Default) {
        QuantumLab.run(progress = progress).also { log("Ran the Quantum lab") }
    }

    suspend fun exportCsv(csv: String): Uri = withContext(Dispatchers.IO) {
        val f = File(store.exportDir, "nchebe-quantum-lab.csv").apply { writeText(csv) }
        FileProvider.getUriForFile(context, "${context.packageName}.files", f)
    }

    // ------------------------------------------------------------------ activity log

    fun activity(): List<ActivityEvent> =
        store.readSealed(LocalStore.ACTIVITY, s().identity)?.let { ActivityCodec.decode(it) } ?: emptyList()

    private fun log(text: String) {
        val events = (activity() + ActivityEvent(now(), text)).takeLast(500)
        store.writeSealed(LocalStore.ACTIVITY, ActivityCodec.encode(events), s().identity)
    }

    fun wipeOpenedCopies() = store.wipeOpenedCopies()

    private fun displayName(resolver: ContentResolver, uri: Uri): String =
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        } ?: uri.lastPathSegment ?: "file"

    private companion object {
        val SEED_AAD = "nchebe/identity-seed/v1".toByteArray()
    }
}
