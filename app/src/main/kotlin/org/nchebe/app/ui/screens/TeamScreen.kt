package org.nchebe.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.nchebe.app.ui.NchebeViewModel
import org.nchebe.app.ui.UiState
import org.nchebe.app.ui.components.AnimatedQr
import org.nchebe.app.ui.components.SectionCard
import org.nchebe.app.ui.theme.Amber
import org.nchebe.app.ui.theme.Teal

/**
 * Keys held by a group, with a record everyone can check. Every change needs the policy's
 * approvals (two by default), collected in person by QR: no account provider in the middle.
 */
@Composable
fun TeamScreen(state: UiState, vm: NchebeViewModel, copy: (String) -> Unit, openPolicy: () -> Unit) {
    var input by remember { mutableStateOf("") }
    var signed by remember { mutableStateOf<String?>(null) }
    var showHistory by remember { mutableStateOf(false) }
    val roster = state.roster ?: return
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Team", style = MaterialTheme.typography.headlineSmall)
        Text("Roster epoch ${roster.epoch} · ${roster.hashHex().take(16)}…", color = MaterialTheme.colorScheme.onSurfaceVariant)

        SectionCard("Members") {
            state.members.forEach { m ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(m.displayName + if (m.id == state.myMemberId) " (you)" else "")
                        Text(
                            (if (m.hardwareBacked) "Hardware-backed signing keys" else "ML-DSA key in software") +
                                (if (m.isRecoveryTrustee) " · recovery trustee" else ""),
                            style = MaterialTheme.typography.bodySmall, color = if (m.hardwareBacked) Teal else Amber,
                        )
                    }
                    if (m.id != state.myMemberId) TextButton(onClick = { vm.removeMember(m.id) }) { Text("Remove") }
                }
            }
            Text(
                "Removing someone protects files sealed afterwards. It can't take back copies they already have; " +
                    "use Renewal to re-protect the kept archive.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = openPolicy) { Text("Security policy") }
        }

        state.pendingText?.let { pending ->
            SectionCard("Pending change: needs approvals") {
                Text("Show this to another member to approve, then scan or paste their approval below.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                AnimatedQr(pending, Modifier.align(Alignment.CenterHorizontally))
                OutlinedButton(onClick = { copy(pending) }) { Text("Copy pending change") }
            }
        }

        SectionCard("Add, approve or import") {
            Text(
                "Paste a member card to propose adding them, a change to approve it, or an approval to complete your pending change.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(input, { input = it }, label = { Text("Card, change or approval") }, modifier = Modifier.fillMaxWidth(), maxLines = 4)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = input.isNotBlank(), onClick = {
                    val t = input.trim()
                    when {
                        t.startsWith("nchebe-member1:") -> vm.addMember(t)
                        state.pendingText != null -> vm.importApprovals(t)
                        else -> vm.approve(t) { signed = it }
                    }
                    input = ""
                }) { Text("Continue") }
                OutlinedButton(enabled = input.isNotBlank(), onClick = { vm.approve(input.trim()) { signed = it }; input = "" }) { Text("Approve only") }
            }
            signed?.let {
                Text("Your approval. Show it back:", color = MaterialTheme.colorScheme.primary)
                AnimatedQr(it, Modifier.align(Alignment.CenterHorizontally))
                OutlinedButton(onClick = { copy(it) }) { Text("Copy approval") }
            }
        }

        SectionCard("Share the roster history") {
            Text("A new member needs the full signed history to join. Their phone replays and checks every change.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { showHistory = !showHistory }) { Text(if (showHistory) "Hide" else "Show as QR") }
                OutlinedButton(onClick = { copy(vm.exportHistory()) }) { Text("Copy") }
            }
            if (showHistory) AnimatedQr(vm.exportHistory(), Modifier.align(Alignment.CenterHorizontally))
        }

        SectionCard("My member card") {
            AnimatedQr(state.myCard, Modifier.align(Alignment.CenterHorizontally))
            OutlinedButton(onClick = { copy(state.myCard) }) { Text("Copy my card") }
        }
    }
}
