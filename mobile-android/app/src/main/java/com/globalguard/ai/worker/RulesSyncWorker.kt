package com.globalguard.ai.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.globalguard.ai.GlobalGuardApp

class RulesSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? GlobalGuardApp ?: return Result.failure()
        val syncResult = app.repository.syncRules()
        return if (syncResult.isSuccess) Result.success() else Result.retry()
    }
}
