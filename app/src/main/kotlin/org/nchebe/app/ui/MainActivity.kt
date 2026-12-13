package org.nchebe.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import org.nchebe.app.ui.screens.LabScreen
import org.nchebe.app.ui.screens.OnboardingScreen
import org.nchebe.app.ui.screens.OrganizationSetupScreen
import org.nchebe.app.ui.screens.PolicyScreen
import org.nchebe.app.ui.screens.ReadinessScreen
import org.nchebe.app.ui.screens.RecoveryScreen
import org.nchebe.app.ui.screens.TeamScreen
import org.nchebe.app.ui.screens.VaultScreen
import org.nchebe.app.ui.theme.NchebeTheme

class MainActivity : ComponentActivity() {
    private val vm: NchebeViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keys, shares and records on screen: keep them out of screenshots and the recents preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContent {
            NchebeTheme {
                val state by vm.state.collectAsStateWithLifecycle()
                val outgoing by vm.outgoing.collectAsStateWithLifecycle()
                LaunchedEffect(outgoing) {
                    outgoing?.let { (uri, mode) ->
                        val intent = if (mode == "view") {
                            Intent(Intent.ACTION_VIEW).setDataAndType(uri, contentResolver.getType(uri))
                        } else {
                            Intent(Intent.ACTION_SEND).setType(contentResolver.getType(uri) ?: "application/octet-stream").putExtra(Intent.EXTRA_STREAM, uri)
                        }.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        startActivity(Intent.createChooser(intent, null))
                        vm.outgoing.value = null
                    }
                }
                NchebeApp(state, vm, ::copy)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.onResume()
    }

    private fun copy(text: String) {
        getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Nchebe", text))
        Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
    }
}

private enum class Tab(val route: String, val label: String) {
    Readiness("readiness", "Readiness"), Vault("vault", "Vault"), Team("team", "Team"), Recovery("recovery", "Recovery"), Lab("lab", "Lab")
}

@Composable
private fun NchebeApp(state: UiState, vm: NchebeViewModel, copy: (String) -> Unit) {
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(state.message) {
        state.message?.let { snackbar.showSnackbar(it); vm.dismissMessage() }
    }
    val nav = rememberNavController()
    val backStack by nav.currentBackStackEntryAsState()
    val showTabs = state.onboarded && state.roster != null
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (showTabs) NavigationBar {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = backStack?.destination?.route == t.route,
                        onClick = {
                            nav.navigate(t.route) {
                                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true; restoreState = true
                            }
                        },
                        icon = { Text(t.label.first().toString()) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            when {
                state.loading -> CircularProgressIndicator(Modifier.align(Alignment.Center))
                !state.onboarded -> OnboardingScreen(vm)
                state.roster == null -> OrganizationSetupScreen(state, vm, copy)
                else -> NavHost(nav, startDestination = Tab.Readiness.route) {
                    composable(Tab.Readiness.route) { ReadinessScreen(state, vm) }
                    composable(Tab.Vault.route) { VaultScreen(state, vm) }
                    composable(Tab.Team.route) { TeamScreen(state, vm, copy) { nav.navigate("policy") } }
                    composable(Tab.Recovery.route) { RecoveryScreen(state, vm, copy) }
                    composable(Tab.Lab.route) { LabScreen(state, vm) }
                    composable("policy") { PolicyScreen(state, vm) { nav.popBackStack() } }
                }
            }
        }
    }
}
