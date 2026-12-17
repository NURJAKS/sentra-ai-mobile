package com.globalguard.ai.service

import android.content.Context
import java.security.MessageDigest

/**
 * Persistent cross-service deduplication store shared between
 * SentraNotificationListenerService (Layer 1) and ChromeUrlAccessibilityService (Layer 2).
 *
 * Guarantees that the same scam message never triggers repeated overlays/notifications
 * when WhatsApp re-posts summary notifications or when the user reopens the same chat.
 */
object AlertDedupStore {

    private const val PREFS_NAME = "sentra_alert_dedup_v1"
    private const val TTL_MS = 24L * 60L * 60L * 1000L // 24 hours
    private const val MAX_ENTRIES = 180

    private fun fingerprint(rawText: String): String {
        val normalized = rawText
            .lowercase()
            .replace(Regex("\\b\\d{1,2}:\\d{2}\\b"), "") // strip chat timestamps like 10:49
            .replace(Regex("[^a-zа-яёәғқңөұүһі0-9.:/+@-]+"), " ")
            .trim()
            .take(260)
        val digest = MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray(Charsets.UTF_8))
        return digest.take(12).joinToString("") { "%02x".format(it) }
    }

    @Synchronized
    fun wasRecentlyAlerted(context: Context, text: String): Boolean {
        if (text.isBlank()) return true
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val key = fingerprint(text)
        val ts = prefs.getLong(key, 0L)
        if (ts == 0L) return false
        return (System.currentTimeMillis() - ts) < TTL_MS
    }

    @Synchronized
    fun markAlerted(context: Context, text: String) {
        if (text.isBlank()) return
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val editor = prefs.edit()
        editor.putLong(fingerprint(text), now)

        val all = prefs.all
        if (all.size > MAX_ENTRIES) {
            val expired = all.entries
                .filter { (_, v) -> v is Long && (now - v) > TTL_MS }
                .map { it.key }
            expired.forEach { editor.remove(it) }
        }
        editor.apply()
    }
}
