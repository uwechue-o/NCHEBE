package org.nchebe.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.nchebe.app.ui.NchebeViewModel
import org.nchebe.app.ui.UiState
import org.nchebe.app.ui.components.AnimatedQr
import org.nchebe.app.ui.components.SectionCard

@Composable
fun OnboardingScreen(vm: NchebeViewModel) {
    var name by rememberSaveable { mutableStateOf("") }
    Column(
        Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("Nchebe", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary)
        Text("Community-owned security for the post-quantum era.", style = MaterialTheme.typography.titleMedium)
        Text(
            "Your keys are created on this phone and stay here. No company or server ever holds them. " +
                "Files you seal can be opened by your team, and also by the open-source age tool and AgePony.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(name, { name = it }, label = { Text("Your name, as your team knows you") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Button(onClick = { vm.onboard(name) }, enabled = name.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
            Text("Create my keys")
        }
    }
}

/** After onboarding and before belonging to an organization: start one, or join one in person. */
@Composable
fun OrganizationSetupScreen(state: UiState, vm: NchebeViewModel, copy: (String) -> Unit) {
    var org by rememberSaveable { mutableStateOf("") }
    var pasted by remember { mutableStateOf("") }
    var signed by remember { mutableStateOf<String?>(null) }
    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("Hello, ${state.myName}", style = MaterialTheme.typography.headlineSmall)
        SectionCard("Start an organization") {
            Text("You become its first member. Everyone else joins in person.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(org, { org = it }, label = { Text("Organization name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Button(onClick = { vm.createOrganization(org) }, enabled = org.isNotBlank()) { Text("Create") }
        }
        SectionCard("Join an organization") {
            Text("1. Show your member card to a current member.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            AnimatedQr(state.myCard, Modifier.align(Alignment.CenterHorizontally))
            OutlinedButton(onClick = { copy(state.myCard) }) { Text("Copy my card") }
            Text(
                "2. Approve the change they show you (this proves you hold your keys). " +
                    "3. Paste the history they send once the change is applied.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(pasted, { pasted = it }, label = { Text("Paste a roster change or history") }, modifier = Modifier.fillMaxWidth(), maxLines = 4)
            Button(onClick = {
                val t = pasted.trim()
                if (t.startsWith("nchebe-history1:")) vm.joinWithHistory(t) else vm.approve(t) { signed = it }
            }, enabled = pasted.isNotBlank()) { Text("Continue") }
            signed?.let {
                Text("Show this back to them:", color = MaterialTheme.colorScheme.primary)
                AnimatedQr(it, Modifier.align(Alignment.CenterHorizontally))
                OutlinedButton(onClick = { copy(it) }) { Text("Copy approval") }
            }
        }
    }
}
