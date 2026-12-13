package org.nchebe.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import androidx.work.Configuration
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import org.nchebe.app.data.NchebeRepository
import org.nchebe.app.work.SecurityReviewWorker
import java.util.concurrent.TimeUnit

class NchebeApplication : Application(), Configuration.Provider {
    /** Manual dependency container: the app is small enough not to need a DI framework. */
    val repository by lazy { NchebeRepository(this) }

    override val workManagerConfiguration: Configuration get() = Configuration.Builder().build()

    override fun onCreate() {
        super.onCreate()
        repository.wipeOpenedCopies()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(SecurityReviewWorker.CHANNEL, getString(R.string.notif_channel_reviews), NotificationManager.IMPORTANCE_DEFAULT),
        )
        // Daily local check: keys due for replacement and recovery drills due feed the readiness view.
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            "nchebe-review",
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<SecurityReviewWorker>(1, TimeUnit.DAYS).build(),
        )
    }
}
