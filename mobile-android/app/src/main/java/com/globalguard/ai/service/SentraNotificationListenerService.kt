package com.globalguard.ai.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import com.globalguard.ai.GlobalGuardApp
import com.globalguard.ai.R
import com.globalguard.ai.data.ShieldPrefs
import com.globalguard.ai.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Option 1: Real-Time SMS / WhatsApp / Telegram Social-Engineering & Unknown APK Notification Shield.
 * Privacy-by-Design:
 *  - Only inspects notifications from messaging/SMS/download apps.
 *  - Runs an on-device KZ social-engineering pre-filter first (0 API calls for normal chats).
 *  - Only flagged suspicious messages (fake 1414, bank security scams, OTP theft, .apk) are sent to Sentra AI.
 */
class SentraNotificationListenerService : NotificationListenerService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val recentFingerprints = ConcurrentHashMap<String, Long>()
    private var overlayManager: OverlayManager? = null

    private fun getOverlay(): OverlayManager {
        return overlayManager ?: OverlayManager(this).also { overlayManager = it }
    }

    private val watchedMessagingPackages = setOf(
        "com.google.android.apps.messaging",
        "com.android.mms",
        "com.samsung.android.messaging",
        "com.miui.mms",
        "com.whatsapp",
        "com.whatsapp.w4b",
        "org.telegram.messenger",
        "org.telegram.plus",
        "nekox.messenger"
    )

    private val apkWatchedPackages = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.miui.packageinstaller",
        "com.android.providers.downloads",
        "com.android.chrome",
        "com.whatsapp",
        "com.whatsapp.w4b",
        "org.telegram.messenger"
    )

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        runCatching {
            if (sbn == null) return
            if (!ShieldPrefs.isMasterShieldEnabled(this)) return
            val pkg = sbn.packageName ?: return
            if (pkg == packageName) return

            // Skip bundled Android/WhatsApp group summary & ongoing notifications (fixes repeat alerts!)
            val flags = sbn.notification?.flags ?: 0
            if ((flags and Notification.FLAG_GROUP_SUMMARY) != 0) return
            if ((flags and Notification.FLAG_ONGOING_EVENT) != 0) return

            val extras = sbn.notification?.extras ?: return
            val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim().orEmpty()
            val text = (
                extras.getCharSequence(Notification.EXTRA_BIG_TEXT)
                    ?: extras.getCharSequence(Notification.EXTRA_TEXT)
                )?.toString()?.trim().orEmpty()

            if (text.length < 6 && title.length < 4) return

            // Shared persistent 24-hour dedup across NotificationListener + AccessibilityService
            if (AlertDedupStore.wasRecentlyAlerted(this, text)) return
            val fingerprint = "$pkg|$title|${text.take(90)}"
            val now = System.currentTimeMillis()
            val prev = recentFingerprints[fingerprint] ?: 0L
            if (now - prev < DEDUP_MS) return
            recentFingerprints[fingerprint] = now

            val combinedLower = "$title $text".lowercase()

            // 1. Detect unknown .APK download or install attempts (especially from WhatsApp/Chrome)
            if (pkg in apkWatchedPackages && ScamPreFilter.looksLikeApkThreat(combinedLower)) {
                AlertDedupStore.markAlerted(this, text)
                runCatching { cancelNotification(sbn.key) }
                getOverlay().showSmsScamOverlay(
                    title = "Опасный .APK файл заблокирован!",
                    sourceLabel = if (pkg.contains("whatsapp")) "WhatsApp" else "Загрузка",
                    riskPercent = 96,
                    explanation = "Обнаружена попытка скачать/установить неизвестный .APK файл ($title). Мошенники рассылают банковские трояны под видом фото или приложений!",
                    reasons = listOf(
                        "Не устанавливайте .APK файлы из WhatsApp, SMS и Telegram",
                        "Отправлено уведомление в Семейный щит (если подключён)"
                    ),
                    shareText = "$title: $text",
                    onDismissed = { AlertDedupStore.markAlerted(this, text) }
                )
                showScamAlertNotification(
                    title = "Qalqan AI • Опасная установка .APK!",
                    body = "Обнаружена попытка скачать/установить неизвестный .APK файл ($title). Не устанавливайте приложения из мессенджеров!",
                    shareText = "$title: $text"
                )
                val app = application as? GlobalGuardApp ?: return
                scope.launch {
                    app.repository.sendFamilyAlert(
                        threatType = "apk_install",
                        target = "$title — ${text.take(120)}",
                        riskPercent = 95,
                        summary = "На телефоне обнаружена попытка скачать или установить неизвестный .APK файл через $pkg."
                    )
                }
                return
            }

            // 2. Watch SMS / WhatsApp / Telegram notifications with smart RU + KK behavioral pre-filter
            if (pkg !in watchedMessagingPackages) return
            if (!ScamPreFilter.isSuspiciousMessage(title, text)) return
            AlertDedupStore.markAlerted(this, text)

            val app = application as? GlobalGuardApp ?: return
            val appSource = when {
                pkg.contains("whatsapp") -> "whatsapp"
                pkg.contains("telegram") -> "telegram"
                else -> "sms"
            }
            val sourceDisplay = when (appSource) {
                "whatsapp" -> "WhatsApp"
                "telegram" -> "Telegram"
                else -> "SMS"
            }

            scope.launch {
                val res = app.repository.checkSms(
                    sender = title,
                    message = text,
                    appSource = appSource
                )
                res.onSuccess { verdict ->
                    Log.i(TAG, "SMS Shield checked ($appSource/$title) -> ${verdict.verdict} (${verdict.riskPercent}%)")
                    if (verdict.isScam || verdict.riskPercent >= 55) {
                        val header = if (verdict.category == "fake_1414") {
                            "ОПАСНО • Фейк 1414 ($title)"
                        } else if (verdict.isScam) {
                            "ОПАСНО • Мошенничество ($title)"
                        } else {
                            "Внимание • Подозрительное сообщение ($title)"
                        }
                        val exp = verdict.explanation.ifBlank {
                            "Возможна попытка мошенничества от $title. Никому не называйте SMS-коды!"
                        }
                        if (verdict.riskPercent >= 85) {
                            runCatching { cancelNotification(sbn.key) }
                        }
                        if (verdict.isScam || verdict.riskPercent >= 65) {
                            getOverlay().showSmsScamOverlay(
                                title = header,
                                sourceLabel = sourceDisplay,
                                riskPercent = verdict.riskPercent,
                                explanation = exp,
                                reasons = verdict.reasons,
                                shareText = "От: $title\n$text",
                                onDismissed = { AlertDedupStore.markAlerted(this@SentraNotificationListenerService, text) }
                            )
                        }
                        showScamAlertNotification(
                            title = "$header (${verdict.riskPercent}%)",
                            body = exp,
                            shareText = "От: $title\n$text"
                        )
                    }
                }.onFailure { err ->
                    Log.w(TAG, "SMS check failed: ${err.message}")
                }
            }
        }.onFailure { err ->
            Log.w(TAG, "Notification inspect error: ${err.message}")
        }
    }

    private fun showScamAlertNotification(title: String, body: String, shareText: String) {
        runCatching {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                "Тревоги СМС и соц. инженерии Qalqan AI",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Мгновенные предупреждения о фейк-1414, мошеннических СМС и опасных .APK"
                enableVibration(true)
            }
            nm.createNotificationChannel(channel)

            val openIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra("inspect_sms_text", shareText)
            }
            val pi = PendingIntent.getActivity(
                this,
                (System.currentTimeMillis() and 0x7FFF).toInt(),
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val notif = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_sentra_logo)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()

            nm.notify((System.currentTimeMillis() % 100000).toInt() + 5000, notif)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }

    companion object {
        private const val TAG = "SentraSmsShield"
        private const val ALERT_CHANNEL_ID = "sentra_sms_scam_alerts"
        private const val DEDUP_MS = 30_000L
    }
}
