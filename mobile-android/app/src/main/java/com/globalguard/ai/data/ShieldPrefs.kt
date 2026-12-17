package com.globalguard.ai.data

import android.content.Context
import java.util.UUID

/**
 * Persisted state for the Sentra AI Master Protection Toggle and Family Shield (Guardian Mode).
 */
object ShieldPrefs {
    private const val PREFS_NAME = "sentra_shield_prefs"
    private const val KEY_MASTER_ENABLED = "master_shield_enabled"
    private const val KEY_DEVICE_ID = "device_id"
    private const val KEY_FAMILY_PAIRED = "family_paired"
    private const val KEY_GUARDIAN_NAME = "guardian_name"
    private const val KEY_PROTECTED_NAME = "protected_name"
    private const val KEY_PROTECTED_PHONE = "protected_phone"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isMasterShieldEnabled(context: Context): Boolean {
        return prefs(context).getBoolean(KEY_MASTER_ENABLED, true)
    }

    fun setMasterShieldEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_MASTER_ENABLED, enabled).apply()
    }

    fun getOrCreateDeviceId(context: Context): String {
        val p = prefs(context)
        val existing = p.getString(KEY_DEVICE_ID, null)
        if (!existing.isNullOrBlank()) return existing
        val fresh = "sentra-" + UUID.randomUUID().toString().take(12)
        p.edit().putString(KEY_DEVICE_ID, fresh).apply()
        return fresh
    }

    fun isFamilyPaired(context: Context): Boolean = prefs(context).getBoolean(KEY_FAMILY_PAIRED, false)
    fun getGuardianName(context: Context): String = prefs(context).getString(KEY_GUARDIAN_NAME, "") ?: ""
    fun getProtectedName(context: Context): String = prefs(context).getString(KEY_PROTECTED_NAME, "Мама / Родитель") ?: "Мама / Родитель"
    fun getProtectedPhone(context: Context): String = prefs(context).getString(KEY_PROTECTED_PHONE, "") ?: ""

    fun saveFamilyPairing(
        context: Context,
        guardianName: String,
        protectedName: String,
        protectedPhone: String
    ) {
        prefs(context).edit()
            .putBoolean(KEY_FAMILY_PAIRED, true)
            .putString(KEY_GUARDIAN_NAME, guardianName)
            .putString(KEY_PROTECTED_NAME, protectedName)
            .putString(KEY_PROTECTED_PHONE, protectedPhone)
            .apply()
    }

    fun clearFamilyPairing(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_FAMILY_PAIRED, false)
            .remove(KEY_GUARDIAN_NAME)
            .apply()
    }
}
