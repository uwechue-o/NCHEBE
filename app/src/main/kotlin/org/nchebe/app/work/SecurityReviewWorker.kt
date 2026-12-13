package org.nchebe.app.work

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import org.nchebe.app.NchebeApplication
import org.nchebe.app.R

/**
 * Runs locally once a day: if keys are due for replacement, a recovery drill is due, or files
 * still rely on classical locks, it posts a gentle reminder. Nothing leaves the phone.
 */
class SecurityReviewWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val repo = (applicationContext as NchebeApplication).repository
        if (!repo.isOnboarded) return Result.success()
        val report = try {
            repo.unlock()
            repo.readiness()
        } catch (_: Exception) {
            null // e.g. the phone is locked, so Keystore keys are unavailable; try again tomorrow
        } ?: return Result.success()

        val reasons = buildList {
            if (report.keysDueForReplacement.isNotEmpty()) add("keys due for replacement")
            if (report.recoveryConfigured && report.recoveryDrillDue) add("a recovery drill is due")
            if (report.classicalOnly > 0) add("${report.classicalOnly} file(s) still use classical locks")
        }
        if (reasons.isNotEmpty()) notify("Security review: " + reasons.joinToString(", "))
        return Result.success()
    }

    private fun notify(text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(applicationContext, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val n = NotificationCompat.Builder(applicationContext, CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("Nchebe")
            .setContentText(text)
            .setAutoCancel(true)
            .build()
        applicationContext.getSystemService(NotificationManager::class.java).notify(1, n)
    }

    companion object {
        const val CHANNEL = "reviews"
    }
}
