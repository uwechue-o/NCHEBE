package org.nchebe.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import org.nchebe.app.ui.NchebeViewModel
import org.nchebe.app.ui.UiState
import org.nchebe.app.ui.components.SectionCard
import org.nchebe.app.ui.theme.Amber
import org.nchebe.app.ui.theme.Teal
import org.nchebe.governance.SecurityPolicy
import java.text.DateFormat
import java.util.Date

@Composable
fun VaultScreen(state: UiState, vm: NchebeViewModel) {
    val resolver = LocalContext.current.contentResolver
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) vm.seal(uris, resolver)
    }
    val import = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importSealed(uri, resolver)
    }
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Vault", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Files are sealed for every current member${if (state.roster?.recoveryRecipient != null) " and the recovery key" else ""}. " +
                "You can also use \"Seal with Nchebe\" from any app's share menu.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { pick.launch(arrayOf("*/*")) }) { Text("Seal files") }
            OutlinedButton(onClick = { import.launch(arrayOf("*/*")) }) { Text("Import .age") }
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(state.files, key = { it.fileId }) { e ->
                val pq = e.lockMethods.isNotEmpty() && e.lockMethods.all { it in SecurityPolicy.POST_QUANTUM_METHODS }
                SectionCard(e.displayName) {
                    Text(
                        (if (pq) "Post-quantum · " else "Classical · ") + e.lockMethods.joinToString().ifEmpty { "unknown lock" },
                        color = if (pq) Teal else Amber,
                    )
                    Text(
                        "Sealed for ${e.sealedTo.size} · ${DateFormat.getDateInstance().format(Date(e.lastProtectedAt * 1000))}" +
                            (if (e.renewals.isNotEmpty()) " · renewed ${e.renewals.size}×" else "") +
                            (if (e.hasManifest) " · signed manifest" else ""),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row {
                        TextButton(onClick = { vm.open(e.fileId) }) { Text("Open") }
                        TextButton(onClick = { vm.exportSealed(e.fileId) }) { Text("Send sealed") }
                    }
                }
            }
        }
    }
}
