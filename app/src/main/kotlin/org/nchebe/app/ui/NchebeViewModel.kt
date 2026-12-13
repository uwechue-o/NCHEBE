package org.nchebe.app.ui

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nchebe.app.NchebeApplication
import org.nchebe.app.data.ActivityEvent
import org.nchebe.app.data.NchebeRepository
import org.nchebe.app.security.KeystoreProtection
import org.nchebe.archive.ArchiveEntry
import org.nchebe.archive.ReadinessReport
import org.nchebe.archive.RenewalAction
import org.nchebe.governance.Member
import org.nchebe.governance.Roster
import org.nchebe.governance.SecurityPolicy
import org.nchebe.lab.QuantumLab

data class UiState(
    val loading: Boolean = true,
    val onboarded: Boolean = false,
    val myName: String = "",
    val myMemberId: String = "",
    val myCard: String = "",
    val hardwareLevel: KeystoreProtection.SecurityLevel = KeystoreProtection.SecurityLevel.UNKNOWN,
    val signingHardwareBacked: Boolean = false,
    val roster: Roster? = null,
    val members: List<Member> = emptyList(),
    val pendingText: String? = null,
    val files: List<ArchiveEntry> = emptyList(),
    val readiness: ReadinessReport? = null,
    val renewalPlan: List<RenewalAction> = emptyList(),
    val activity: List<ActivityEvent> = emptyList(),
    val recoveryShares: List<String> = emptyList(),
    val labProgress: Pair<Int, Int>? = null,
    val labResult: QuantumLab.Result? = null,
    val message: String? = null,
)

class NchebeViewModel(app: Application) : AndroidViewModel(app) {
    private val repo: NchebeRepository = (app as NchebeApplication).repository
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    /** Uris for the system to open or share, consumed once by the activity. */
    val outgoing = MutableStateFlow<Pair<Uri, String>?>(null)

    init {
        if (!repo.isOnboarded) _state.update { it.copy(loading = false, onboarded = false) }
        else launchCatching { repo.unlock(); refresh() }
    }

    private fun launchCatching(block: suspend () -> Unit) = viewModelScope.launch {
        try {
            block()
        } catch (e: Exception) {
            android.util.Log.w("Nchebe", "action failed", e)
            _state.update { it.copy(loading = false, message = e.message ?: "Something went wrong") }
        }
    }

    /** Reads every record (each is an age file: decryption stays off the main thread). */
    private suspend fun refresh() = withContext(Dispatchers.IO) {
        val roster = repo.roster()
        val me = repo.myMember()
        val signer = repo.unlock().signer
        val readiness = repo.readiness()
        val plan = repo.renewalPlan()
        _state.update {
            it.copy(
                loading = false, onboarded = true,
                myName = me.displayName, myMemberId = me.id, myCard = me.encodeCard(),
                hardwareLevel = repo.securityLevel, signingHardwareBacked = signer.hardwareBacked,
                roster = roster, members = roster?.members?.values?.sortedBy { m -> m.displayName } ?: emptyList(),
                pendingText = repo.pendingText(),
                files = repo.register().entries.sortedByDescending { e -> e.lastProtectedAt },
                readiness = readiness, renewalPlan = plan,
                activity = repo.activity().reversed(),
            )
        }
    }

    /** Called when the app returns to the foreground: files may have been sealed from the share menu. */
    fun onResume() {
        if (_state.value.onboarded) launchCatching { refresh() }
    }

    fun dismissMessage() = _state.update { it.copy(message = null) }
    private fun say(msg: String) = _state.update { it.copy(message = msg) }

    private fun describe(r: NchebeRepository.ProposalResult) = when (r) {
        NchebeRepository.ProposalResult.Applied -> "Done."
        is NchebeRepository.ProposalResult.NeedsApprovals ->
            "Waiting for approvals (${r.required} needed). Show the pending change to another member."
    }

    fun onboard(name: String) = launchCatching { repo.onboard(name); refresh() }
    fun createOrganization(name: String) = launchCatching { repo.createOrganization(name); refresh() }
    fun joinWithHistory(text: String) = launchCatching { repo.joinWithHistory(text); refresh(); say("Joined.") }
    fun addMember(card: String) = launchCatching { say(describe(repo.proposeAddMember(card))); refresh() }
    fun removeMember(id: String) = launchCatching { say(describe(repo.proposeRemoveMember(id))); refresh() }
    fun updatePolicy(p: SecurityPolicy) = launchCatching { say(describe(repo.proposePolicy(p))); refresh() }
    fun importApprovals(text: String) = launchCatching { say(describe(repo.importApprovals(text))); refresh() }
    fun approve(text: String, onSigned: (String) -> Unit) = launchCatching { onSigned(repo.approve(text)); refresh() }
    fun exportHistory(): String = repo.exportHistory()

    fun seal(uris: List<Uri>, resolver: ContentResolver) = launchCatching {
        val n = repo.seal(uris, resolver); refresh(); say("Sealed $n file(s).")
    }

    fun importSealed(uri: Uri, resolver: ContentResolver) = launchCatching { repo.importSealed(uri, resolver); refresh() }

    fun open(fileId: String) = launchCatching {
        try {
            outgoing.value = repo.open(fileId) to "view"
        } catch (_: org.nchebe.crypto.age.AgeException) {
            say("This file can't be opened with your keys.") // one calm message; the kind stays in logs
        }
    }

    fun exportSealed(fileId: String) = launchCatching { outgoing.value = repo.exportSealed(fileId) to "send" }
    fun renewAll() = launchCatching { val n = repo.renewAll(); refresh(); say("Renewed $n file(s).") }

    fun createRecovery() = launchCatching {
        val (shares, result) = repo.createRecovery()
        _state.update { it.copy(recoveryShares = shares) }
        refresh()
        say("Recovery key created. Give one share to each trustee, in person. ${describe(result)}")
    }

    fun clearShares() = _state.update { it.copy(recoveryShares = emptyList()) }

    fun drill(shares: List<String>) = launchCatching {
        val ok = repo.drill(shares); refresh()
        say(if (ok) "Recovery drill passed: these shares rebuild the organization's key." else "Recovery drill failed: check the shares.")
    }

    fun runLab() = launchCatching {
        _state.update { it.copy(labProgress = 0 to 9, labResult = null) }
        val result = repo.runLab { s, t -> _state.update { it.copy(labProgress = s to t) } }
        _state.update { it.copy(labProgress = null, labResult = result) }
        refresh()
    }

    fun exportLab() = launchCatching {
        val r = _state.value.labResult ?: return@launchCatching
        outgoing.value = repo.exportCsv(deviceCsvHeader() + r.toCsv()) to "send"
    }

    private fun deviceCsvHeader() = buildString {
        appendLine("# device=${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
        appendLine("# soc=${if (android.os.Build.VERSION.SDK_INT >= 31) android.os.Build.SOC_MODEL else "unknown"}")
        appendLine("# android_sdk=${android.os.Build.VERSION.SDK_INT}")
        appendLine("# keystore=${_state.value.hardwareLevel}")
    }
}
