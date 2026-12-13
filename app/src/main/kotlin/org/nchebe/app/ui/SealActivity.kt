package org.nchebe.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.content.IntentCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import org.nchebe.app.NchebeApplication

/**
 * "Seal with Nchebe" in any app's share menu: the document is sealed straight into the vault
 * for the whole team, without the person having to learn a new workflow.
 *
 * Honest limit, shown to the person: the original, unencrypted copy stays in the app it came
 * from, and Nchebe can't remove it.
 */
class SealActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uris: List<Uri> = when (intent?.action) {
            Intent.ACTION_SEND -> listOfNotNull(IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java))
            Intent.ACTION_SEND_MULTIPLE -> IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
            else -> emptyList()
        }
        val repo = (application as NchebeApplication).repository
        if (uris.isEmpty() || !repo.isOnboarded) {
            Toast.makeText(this, if (uris.isEmpty()) "Nothing to seal" else "Open Nchebe to set up your keys first", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        lifecycleScope.launch {
            val msg = try {
                repo.unlock()
                val n = repo.seal(uris, contentResolver)
                "Sealed $n file(s) for your team. The original copy is still in the app it came from."
            } catch (e: Exception) {
                android.util.Log.w("Nchebe", "share-target seal failed", e)
                "Couldn't seal: ${e.message}"
            }
            Toast.makeText(this@SealActivity, msg, Toast.LENGTH_LONG).show()
            finish()
        }
    }
}
