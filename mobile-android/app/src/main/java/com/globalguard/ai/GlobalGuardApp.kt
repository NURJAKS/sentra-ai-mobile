package com.globalguard.ai

import android.app.Application
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.TdlibSessionManager
import com.globalguard.ai.worker.RulesSyncWorker
import java.util.concurrent.TimeUnit

class GlobalGuardApp : Application() {

    lateinit var repository: GlobalGuardRepository
        private set

    lateinit var tdlibSessionManager: TdlibSessionManager
        private set

    override fun onCreate() {
        super.onCreate()
        repository = GlobalGuardRepository(this)
        tdlibSessionManager = TdlibSessionManager(this)
        scheduleRulesSync()
    }

    private fun scheduleRulesSync() {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()

        val request = PeriodicWorkRequestBuilder<RulesSyncWorker>(6, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()

        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            "globalguard_rules_sync",
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }
}
