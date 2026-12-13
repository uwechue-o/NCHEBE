package org.nchebe.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.nchebe.app.security.KeystoreProtection
import org.nchebe.app.ui.NchebeViewModel
import org.nchebe.app.ui.UiState
import org.nchebe.app.ui.components.KeyValueRow
import org.nchebe.app.ui.components.SectionCard
import org.nchebe.app.ui.theme.Amber
import org.nchebe.app.ui.theme.Coral
import org.nchebe.app.ui.theme.Teal
import java.text.DateFormat
import java.util.Date

/** Which records are protected, and what is due. Reads headers only: nothing is decrypted. */
@Composable
fun ReadinessScreen(state: UiState, vm: NchebeViewModel) {
    val r = state.readiness
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Security readiness", style = MaterialTheme.typography.headlineSmall)
        state.roster?.let { Text("Organization epoch ${it.epoch} · ${it.members.size} member(s)", color = MaterialTheme.colorScheme.onSurfaceVariant) }

        if (r != null) {
            SectionCard("Kept files") {
                KeyValueRow("Files managed", r.filesManaged.toString())
                KeyValueRow("Post-quantum protected", "${r.postQuantumPercent}%", Teal)
                LinearProgressIndicator(progress = { r.postQuantumPercent / 100f }, modifier = Modifier.fillMaxWidth().height(8.dp))
                KeyValueRow("Post-quantum protection verified", r.postQuantumProtected.toString())
                KeyValueRow("Classical public-key protection", r.classicalOnly.toString(), if (r.classicalOnly > 0) Amber else MaterialTheme.colorScheme.onSurface)
                KeyValueRow("Status unknown", r.unknown.toString())
            }
            SectionCard("Organization") {
                KeyValueRow("Recovery", if (r.recoveryConfigured) "${state.roster?.policy?.recoveryThreshold}-of-${state.roster?.policy?.recoveryShares} configured" else "Not set up", if (r.recoveryConfigured) Teal else Coral)
                KeyValueRow(
                    "Recovery drill",
                    r.lastDrillAt.let { last ->
                        when {
                            r.recoveryDrillDue -> "Due"
                            last != null -> DateFormat.getDateInstance().format(Date(last * 1000))
                            else -> "—"
                        }
                    },
                    if (r.recoveryDrillDue) Coral else Teal,
                )
                KeyValueRow("Verified member identities", "${r.verifiedMembers} / ${r.totalMembers}")
                KeyValueRow("Keys due for replacement", r.keysDueForReplacement.size.toString(), if (r.keysDueForReplacement.isEmpty()) Teal else Amber)
            }
        }

        SectionCard("This phone") {
            KeyValueRow(
                "Wrapping key",
                when (state.hardwareLevel) {
                    KeystoreProtection.SecurityLevel.STRONGBOX -> "StrongBox"
                    KeystoreProtection.SecurityLevel.TEE -> "Secure hardware (TEE)"
                    KeystoreProtection.SecurityLevel.SOFTWARE -> "Software only"
                    KeystoreProtection.SecurityLevel.UNKNOWN -> "Unknown"
                },
            )
            KeyValueRow("Signing keys (ECDSA + ML-DSA)", if (state.signingHardwareBacked) "Both in hardware" else "ML-DSA in software, wrapped", if (state.signingHardwareBacked) Teal else Amber)
            val hardware = state.hardwareLevel == KeystoreProtection.SecurityLevel.TEE || state.hardwareLevel == KeystoreProtection.SecurityLevel.STRONGBOX
            Text(
                "Your post-quantum file key (ML-KEM) can't be stored in Android Keystore yet, so it is kept encrypted under " +
                    (if (hardware) "a hardware key" else "a Keystore key that this phone does not keep in secure hardware") +
                    " and unwrapped in memory only while in use.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (state.renewalPlan.isNotEmpty()) {
            SectionCard("Renewal needed") {
                state.renewalPlan.take(8).forEach { a ->
                    KeyValueRow(a.entry.displayName, a.kind.name.lowercase().replace('_', ' '), Amber)
                    Text(a.reason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(
                    "Renewal protects the kept archive from now on. It can't protect copies someone already collected.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(onClick = vm::renewAll) { Text("Renew ${state.renewalPlan.size} file(s)") }
            }
        }

        if (state.activity.isNotEmpty()) {
            SectionCard("Activity on this phone") {
                state.activity.take(10).forEach {
                    KeyValueRow(it.text, DateFormat.getDateInstance(DateFormat.SHORT).format(Date(it.at * 1000)))
                }
            }
        }
    }
}
