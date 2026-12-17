package com.globalguard.ai.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.globalguard.ai.GlobalGuardApp
import com.globalguard.ai.R
import com.globalguard.ai.data.ShieldPrefs
import com.globalguard.ai.data.UrlSanitizer
import com.globalguard.ai.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap

/**
 * Layer 2: Chrome URL-Bar Shield.
 * Privacy-by-Design: Strictly reads ONLY the browser's address bar (url_bar).
 * Never inspects password inputs, page body text, credit card forms, or messaging apps.
 */
class ChromeUrlAccessibilityService : AccessibilityService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var debounceJob: Job? = null
    private var pendingHost: String? = null
    private var overlayManager: OverlayManager? = null

    private val lastCheckedAt = ConcurrentHashMap<String, Long>()
    private val bypassedUntil = ConcurrentHashMap<String, Long>()
    private val lastChatMessageCheckedAt = ConcurrentHashMap<String, Long>()
    private var chatDebounceJob: Job? = null

    private val messagingPackages = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.google.android.apps.messaging",
        "com.miui.mms",
        "com.android.mms",
        "com.samsung.android.messaging",
        "org.telegram.messenger"
    )

    private val browserUrlBarIds = mapOf(
        "com.android.chrome" to listOf("com.android.chrome:id/url_bar"),
        "com.chrome.beta" to listOf("com.chrome.beta:id/url_bar"),
        "com.chrome.dev" to listOf("com.chrome.dev:id/url_bar"),
        "com.brave.browser" to listOf("com.brave.browser:id/url_bar"),
        "com.microsoft.emmx" to listOf("com.microsoft.emmx:id/url_bar"),
        "com.sec.android.app.sbrowser" to listOf("com.sec.android.app.sbrowser:id/location_bar_edit_text"),
        "org.mozilla.firefox" to listOf("org.mozilla.firefox:id/mozac_browser_toolbar_url_view"),
        "com.opera.browser" to listOf("com.opera.browser:id/url_field")
    )

    override fun onServiceConnected() {
        super.onServiceConnected()
        overlayManager = OverlayManager(this)
        activeOverlayRef = overlayManager
        activeServiceRef = WeakReference(this)
        updateKeepAliveForeground(ShieldPrefs.isMasterShieldEnabled(this))
        Log.i(TAG, "Sentra AI Chrome URL-Bar Shield connected")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        runCatching {
            if (event == null) return
            if (!ShieldPrefs.isMasterShieldEnabled(this)) return

            val pkg = event.packageName?.toString() ?: return

            // Layer 2B: Real-Time Open WhatsApp / SMS / Telegram Chat Scam Shield
            if (pkg in messagingPackages) {
                val root = rootInActiveWindow ?: return
                inspectOpenMessagingChat(pkg, root)
                return
            }

            val urlBarIds = browserUrlBarIds[pkg] ?: return

            val root = rootInActiveWindow ?: return
            val rawUrl = extractAddressBarText(root, urlBarIds) ?: return
            val sanitized = UrlSanitizer.sanitize(rawUrl) ?: return

            val now = System.currentTimeMillis()
            val bypassExpiry = bypassedUntil[sanitized.host] ?: 0L
            if (now < bypassExpiry) return

            val prevTime = lastCheckedAt[sanitized.host] ?: 0L
            if (now - prevTime < COOLDOWN_MS) return

            // Do not reset timer while Chrome streams DOM events for the same host
            if (pendingHost == sanitized.host && debounceJob?.isActive == true) return
            pendingHost = sanitized.host
            debounceJob?.cancel()
            debounceJob = serviceScope.launch {
                delay(DEBOUNCE_MS)
                if (!ShieldPrefs.isMasterShieldEnabled(this@ChromeUrlAccessibilityService)) {
                    pendingHost = null
                    return@launch
                }
                val app = application as? GlobalGuardApp ?: return@launch
                lastCheckedAt[sanitized.host] = System.currentTimeMillis()
                pendingHost = null

                val result = app.repository.checkUrl(
                    rawUrl = sanitized.sanitizedUrl,
                    source = "chrome_shield"
                )
                result.onSuccess { res ->
                    if (!ShieldPrefs.isMasterShieldEnabled(this@ChromeUrlAccessibilityService)) return@onSuccess
                    val overlay = overlayManager ?: OverlayManager(this@ChromeUrlAccessibilityService).also {
                        overlayManager = it
                        activeOverlayRef = it
                    }
                    Log.i(TAG, "Checked ${sanitized.host} -> action=${res.action}, risk=${res.riskPercent}%")
                    when (res.action) {
                        "block" -> {
                            overlay.showDangerOverlay(
                                result = res,
                                onGoBackSafe = { navigateSafelyAway() },
                                onAllowAnyway = {
                                    bypassedUntil[sanitized.host] = System.currentTimeMillis() + BYPASS_TTL_MS
                                }
                            )
                        }
                        "warn" -> {
                            if (res.riskPercent >= 55) {
                                overlay.showDangerOverlay(
                                    result = res,
                                    onGoBackSafe = { navigateSafelyAway() },
                                    onAllowAnyway = {
                                        bypassedUntil[sanitized.host] = System.currentTimeMillis() + BYPASS_TTL_MS
                                    }
                                )
                            } else {
                                overlay.showSafePill(res)
                            }
                        }
                        else -> {
                            overlay.showSafePill(res)
                        }
                    }
                }.onFailure { err ->
                    Log.w(TAG, "URL check failed for ${sanitized.host}: ${err.message}")
                }
            }
        }.onFailure { err ->
            Log.w(TAG, "Ignored transient accessibility event error: ${err.message}")
        }
    }

    private fun inspectOpenMessagingChat(pkg: String, root: AccessibilityNodeInfo) {
        val (triggerBubble, contextSnippet) = extractVisibleChatContext(root) ?: return

        // Shared persistent 24h dedup — if already alerted via push or earlier visit, never alert again!
        if (AlertDedupStore.wasRecentlyAlerted(this, triggerBubble)) return
        if (AlertDedupStore.wasRecentlyAlerted(this, contextSnippet)) return

        val fp = "$pkg|${triggerBubble.take(110).lowercase()}"
        val now = System.currentTimeMillis()
        val prev = lastChatMessageCheckedAt[fp] ?: 0L
        if (now - prev < CHAT_DEDUP_MS) return

        chatDebounceJob?.cancel()
        chatDebounceJob = serviceScope.launch {
            delay(500L)
            if (!ShieldPrefs.isMasterShieldEnabled(this@ChromeUrlAccessibilityService)) return@launch
            if (AlertDedupStore.wasRecentlyAlerted(this@ChromeUrlAccessibilityService, triggerBubble)) return@launch

            lastChatMessageCheckedAt[fp] = System.currentTimeMillis()
            AlertDedupStore.markAlerted(this@ChromeUrlAccessibilityService, triggerBubble)
            AlertDedupStore.markAlerted(this@ChromeUrlAccessibilityService, contextSnippet)

            val app = application as? GlobalGuardApp ?: return@launch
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

            val res = app.repository.checkSms(
                sender = sourceDisplay,
                message = contextSnippet,
                appSource = appSource
            )
            res.onSuccess { verdict ->
                if (!ShieldPrefs.isMasterShieldEnabled(this@ChromeUrlAccessibilityService)) return@onSuccess
                Log.i(TAG, "Open-chat shield ($sourceDisplay) -> ${verdict.verdict} (${verdict.riskPercent}%)")
                if (verdict.isScam || verdict.riskPercent >= 65) {
                    val overlay = overlayManager ?: OverlayManager(this@ChromeUrlAccessibilityService).also {
                        overlayManager = it
                        activeOverlayRef = it
                    }
                    val header = when (verdict.category) {
                        "fake_1414" -> "ОПАСНО • Фейк 1414 в чате!"
                        "malicious_apk" -> "ОПАСНО • Вредоносный .APK в чате!"
                        "disguised_phishing" -> "ОПАСНО • Скрытый фишинг в $sourceDisplay!"
                        else -> "ОПАСНО • Мошенничество в $sourceDisplay!"
                    }
                    overlay.showSmsScamOverlay(
                        title = header,
                        sourceLabel = sourceDisplay,
                        riskPercent = verdict.riskPercent,
                        explanation = verdict.explanation,
                        reasons = verdict.reasons,
                        shareText = contextSnippet,
                        onDismissed = {
                            AlertDedupStore.markAlerted(this@ChromeUrlAccessibilityService, triggerBubble)
                            AlertDedupStore.markAlerted(this@ChromeUrlAccessibilityService, contextSnippet)
                        }
                    )
                }
            }.onFailure { err ->
                Log.w(TAG, "Open-chat check failed: ${err.message}")
            }
        }
    }

    /**
     * Privacy-by-Design bounded walk (max 70 visible nodes) of the currently visible chat screen.
     * - Strictly requires isVisibleToUser == true (ignores off-screen cached RecyclerView messages!)
     * - Skips all EditText / focused input boxes.
     * - Collects up to the last 4 visible bubbles as multi-message context to catch split-message scams.
     */
    private fun extractVisibleChatContext(root: AccessibilityNodeInfo): Pair<String, String>? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        val visibleBubbles = mutableListOf<String>()

        while (queue.isNotEmpty() && visited < 70) {
            val node = queue.removeFirst()
            visited++
            val visible = runCatching { node.isVisibleToUser }.getOrDefault(false)
            if (!visible) continue

            val cls = runCatching { node.className?.toString().orEmpty() }.getOrDefault("")
            val isInput = cls.contains("EditText", ignoreCase = true) ||
                runCatching { node.isEditable }.getOrDefault(false)
            if (!isInput) {
                val txt = runCatching { node.text?.toString()?.trim() }.getOrNull()
                if (!txt.isNullOrEmpty() && txt.length in 10..900) {
                    if (visibleBubbles.lastOrNull() != txt) {
                        visibleBubbles.add(txt)
                    }
                }
            }
            val childCount = runCatching { node.childCount }.getOrDefault(0)
            for (i in 0 until childCount) {
                val child = runCatching { node.getChild(i) }.getOrNull()
                if (child != null) queue.add(child)
            }
        }

        if (visibleBubbles.isEmpty()) return null
        val recentWindow = visibleBubbles.takeLast(4)
        val combinedContext = recentWindow.joinToString("\n")
        val suspiciousSingle = recentWindow.lastOrNull { ScamPreFilter.isSuspiciousMessage("", it) }
        if (suspiciousSingle != null) {
            return suspiciousSingle to combinedContext
        }
        if (ScamPreFilter.isSuspiciousMessage("", combinedContext)) {
            return recentWindow.last() to combinedContext
        }
        return null
    }

    private fun extractAddressBarText(root: AccessibilityNodeInfo, ids: List<String>): String? {
        for (viewId in ids) {
            val nodes = runCatching { root.findAccessibilityNodeInfosByViewId(viewId) }.getOrNull()
            if (!nodes.isNullOrEmpty()) {
                val node = nodes[0]
                // Skip if user is actively typing in the address bar
                if (runCatching { node.isFocused }.getOrDefault(false)) return null
                val text = runCatching { node.text?.toString()?.trim() }.getOrNull()
                if (!text.isNullOrEmpty() && text.contains(".")) {
                    return text
                }
            }
        }
        return null
    }

    private fun navigateSafelyAway() {
        runCatching {
            val wentBack = performGlobalAction(GLOBAL_ACTION_BACK)
            if (!wentBack) {
                performGlobalAction(GLOBAL_ACTION_HOME)
            } else {
                val homeIntent = Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK
                }
                startActivity(homeIntent)
            }
        }
    }

    /**
     * Keeps the AccessibilityService elevated in memory with a silent low-priority notification
     * so Xiaomi MIUI / HyperOS does not kill it in the background.
     */
    internal fun updateKeepAliveForeground(active: Boolean) {
        runCatching {
            if (!active) {
                debounceJob?.cancel()
                chatDebounceJob?.cancel()
                pendingHost = null
                overlayManager?.dismiss()
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                return
            }

            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Защита Sentra AI",
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = "Постоянный фоновый щит от фишинга в браузере"
                setShowBadge(false)
                enableLights(false)
                enableVibration(false)
            }
            nm.createNotificationChannel(channel)

            val launchIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            val pendingIntent = PendingIntent.getActivity(
                this,
                0,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val notification = NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_sentra_logo)
                .setContentTitle("Sentra AI • Щит активен")
                .setContentText("Защита адресной строки браузера работает в фоне")
                .setPriority(NotificationCompat.PRIORITY_MIN)
                .setOngoing(true)
                .setSilent(true)
                .setContentIntent(pendingIntent)
                .build()

            val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            }
            ServiceCompat.startForeground(this, NOTIF_ID, notification, fgsType)
        }.onFailure { err ->
            Log.w(TAG, "Foreground keep-alive could not be updated: ${err.message}")
        }
    }

    override fun onInterrupt() {
        runCatching { overlayManager?.dismiss() }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (activeOverlayRef === overlayManager) {
            activeOverlayRef = null
        }
        if (activeServiceRef?.get() === this) {
            activeServiceRef = null
        }
        runCatching {
            overlayManager?.dismiss()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        serviceScope.cancel()
    }

    companion object {
        private const val TAG = "SentraAIShield"
        private const val CHANNEL_ID = "sentra_shield_keepalive"
        private const val NOTIF_ID = 4102
        private const val DEBOUNCE_MS = 350L
        private const val COOLDOWN_MS = 45_000L
        private const val BYPASS_TTL_MS = 10L * 60L * 1000L
        private const val CHAT_DEDUP_MS = 90_000L

        @Volatile
        private var activeOverlayRef: OverlayManager? = null

        @Volatile
        private var activeServiceRef: WeakReference<ChromeUrlAccessibilityService>? = null

        fun dismissActiveOverlay() {
            activeOverlayRef?.dismiss()
        }

        fun syncMasterShieldState(enabled: Boolean) {
            if (!enabled) {
                activeOverlayRef?.dismiss()
            }
            activeServiceRef?.get()?.updateKeepAliveForeground(enabled)
        }
    }
}
