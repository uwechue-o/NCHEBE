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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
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
import org.nchebe.app.ui.components.KeyValueRow
import org.nchebe.app.ui.components.SectionCard
import org.nchebe.app.ui.theme.Amber

/**
 * The organization sets its own policy, above mandatory safe minimums. Mandatory items are
 * shown checked and disabled: no setting can downgrade below them. Changes need approvals.
 */
@Composable
fun PolicyScreen(state: UiState, vm: NchebeViewModel, back: () -> Unit) {
    val current = state.roster?.policy ?: return
    var p by remember(current) { mutableStateOf(current) }
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Organizational security policy", style = MaterialTheme.typography.headlineSmall)
        SectionCard("Requirements") {
            @Composable
            fun Item(label: String, checked: Boolean, mandatory: Boolean, onChange: (Boolean) -> Unit = {}) =
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = checked, onCheckedChange = onChange, enabled = !mandatory)
                    Text(label + if (mandatory) " (required)" else "")
                }
            Item("Require hybrid post-quantum encryption", p.requireHybridPostQuantum, mandatory = true)
            Item("Require verified recipient identities", p.requireVerifiedRecipients, mandatory = true)
            Item("Require two-person emergency recovery", p.recoveryThreshold >= 2, mandatory = true)
            Item("Require approval for new members", p.membershipApprovals >= 2, mandatory = true)
            Item("Require signatures on all shared documents", p.requireSignedManifests, mandatory = false) {
                p = p.copy(requireSignedManifests = it)
            }
        }
        SectionCard("Key review interval") {
            listOf(90 to "3 months", 180 to "6 months", 365 to "12 months").forEach { (days, label) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = p.keyReviewIntervalDays == days, onClick = { p = p.copy(keyReviewIntervalDays = days) })
                    Text(label)
                }
            }
        }
        SectionCard("Recovery drill interval") {
            listOf(90 to "3 months", 180 to "6 months", 365 to "12 months").forEach { (days, label) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = p.recoveryDrillIntervalDays == days, onClick = { p = p.copy(recoveryDrillIntervalDays = days) })
                    Text(label)
                }
            }
        }
        Text("Safe defaults are mandatory. No setting can downgrade below them.", color = Amber, style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(enabled = p != current, onClick = { vm.updatePolicy(p); back() }) { Text("Propose change") }
            OutlinedButton(onClick = back) { Text("Back") }
        }
    }
}

/** The Quantum lab: measurements for the open dataset on affordable phones. */
@Composable
fun LabScreen(state: UiState, vm: NchebeViewModel) {
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Quantum lab", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Can affordable Android phones provide practical post-quantum security without excluding communities with fewer resources? " +
                "Run the suite and share the CSV with the open dataset. Nothing is uploaded automatically.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        val progress = state.labProgress
        if (progress != null) {
            LinearProgressIndicator(progress = { progress.first / progress.second.toFloat() }, modifier = Modifier.fillMaxWidth())
            Text("Step ${progress.first} of ${progress.second}…")
        } else {
            Button(onClick = vm::runLab) { Text("Run benchmarks") }
        }
        state.labResult?.let { r ->
            SectionCard("Timings (median)") {
                r.timings.forEach { KeyValueRow(it.name, "%.0f µs".format(it.medianMicros)) }
            }
            SectionCard("Throughput") {
                r.throughputMBps.forEach { (k, v) -> KeyValueRow(k, "%.1f MB/s".format(v)) }
            }
            SectionCard("Sizes") {
                (r.sizes + r.overheadBytes).forEach { (k, v) -> KeyValueRow(k, "$v B") }
            }
            OutlinedButton(onClick = vm::exportLab) { Text("Share CSV") }
        }
    }
}
