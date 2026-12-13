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
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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

@Composable
fun RecoveryScreen(state: UiState, vm: NchebeViewModel, copy: (String) -> Unit) {
    val roster = state.roster ?: return
    val policy = roster.policy
    var shareA by remember { mutableStateOf("") }
    var shareB by remember { mutableStateOf("") }
    var shown by remember { mutableIntStateOf(0) }
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Emergency recovery", style = MaterialTheme.typography.headlineSmall)
        SectionCard("How it works") {
            Text(
                "Every sealed file also opens with the organization's recovery key. Nobody holds that key whole: " +
                    "it is split so that any ${policy.recoveryThreshold} of ${policy.recoveryShares} trustees can rebuild it together. " +
                    "One share alone reveals nothing, and it can't read files or change membership.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (state.recoveryShares.isNotEmpty()) {
            SectionCard("Hand out shares: ${shown + 1} of ${state.recoveryShares.size}") {
                Text("Show each share to one trustee, in person. Shares are not stored on this phone.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                val share = state.recoveryShares[shown]
                AnimatedQr(share, Modifier.align(Alignment.CenterHorizontally))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { copy(share) }) { Text("Copy") }
                    if (shown + 1 < state.recoveryShares.size) Button(onClick = { shown++ }) { Text("Next trustee") }
                    else Button(onClick = { shown = 0; vm.clearShares() }) { Text("Done") }
                }
            }
        } else {
            SectionCard("Recovery key") {
                Text(
                    if (roster.recoveryRecipient != null) "Recovery is set up. Creating a new key replaces it; renew files afterwards."
                    else "Recovery isn't set up yet.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(onClick = vm::createRecovery) { Text(if (roster.recoveryRecipient != null) "Replace recovery key" else "Set up recovery") }
            }
        }

        if (roster.recoveryRecipient != null) {
            SectionCard("Recovery drill") {
                Text("Practise before an emergency: two trustees enter their shares. The key is rebuilt, checked, and erased at once.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(shareA, { shareA = it }, label = { Text("First share") }, modifier = Modifier.fillMaxWidth(), maxLines = 2)
                OutlinedTextField(shareB, { shareB = it }, label = { Text("Second share") }, modifier = Modifier.fillMaxWidth(), maxLines = 2)
                Button(enabled = shareA.isNotBlank() && shareB.isNotBlank(), onClick = {
                    vm.drill(listOf(shareA, shareB)); shareA = ""; shareB = ""
                }) { Text("Run drill") }
            }
        }
    }
}
