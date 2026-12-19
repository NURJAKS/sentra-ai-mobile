package com.globalguard.ai.service

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.globalguard.ai.data.MobileCheckUrlResponse
import com.globalguard.ai.ui.MainActivity

class OverlayManager(private val context: Context) {

    private val windowManager = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private var activeView: View? = null
    private var dismissRunnable: Runnable? = null

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            context.resources.displayMetrics
        ).toInt()
    }

    fun dismiss() {
        mainHandler.post {
            dismissRunnable?.let { mainHandler.removeCallbacks(it) }
            dismissRunnable = null
            activeView?.let { v ->
                runCatching { windowManager.removeView(v) }
                activeView = null
            }
        }
    }

    /**
     * Compact, animated Sentra AI safe pill below Chrome address bar for 3.5 seconds on verified safe sites.
     */
    fun showSafePill(result: MobileCheckUrlResponse) {
        if (!Settings.canDrawOverlays(context)) return
        mainHandler.post {
            removeActiveImmediate()

            val container = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(16), dp(10), dp(16), dp(10))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#F2101B33"))
                    cornerRadius = dp(999).toFloat()
                    setStroke(dp(1), Color.parseColor("#10B981"))
                }
                elevation = dp(6).toFloat()
                alpha = 0f
                translationY = -dp(18).toFloat()
            }

            val dot = View(context).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor("#10B981"))
                }
            }
            container.addView(
                dot,
                LinearLayout.LayoutParams(dp(8), dp(8)).apply { rightMargin = dp(8) }
            )

            val label = TextView(context).apply {
                text = "SAFE • ${result.domain} • Qalqan AI"
                setTextColor(Color.parseColor("#F8FAFC"))
                textSize = 12.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }
            container.addView(label)

            container.setOnClickListener {
                dismiss()
                val intent = Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    putExtra("inspect_url", result.sanitizedUrl)
                }
                context.startActivity(intent)
            }

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
                y = dp(104)
            }

            runCatching {
                windowManager.addView(container, params)
                activeView = container
                container.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .setDuration(240L)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
                val runnable = Runnable { dismiss() }
                dismissRunnable = runnable
                mainHandler.postDelayed(runnable, 3500L)
            }
        }
    }

    /**
     * Full-screen precision dark Block Overlay rendered over Chrome when phishing is detected.
     */
    fun showDangerOverlay(
        result: MobileCheckUrlResponse,
        onGoBackSafe: () -> Unit,
        onAllowAnyway: () -> Unit
    ) {
        if (!Settings.canDrawOverlays(context)) return
        mainHandler.post {
            removeActiveImmediate()

            val isBlock = result.action == "block"
            val accentHex = if (isBlock) "#EF4444" else "#F59E0B"
            val tintHex = if (isBlock) "#24EF4444" else "#1FF59E0B"

            val root = object : ScrollView(context) {
                override fun dispatchKeyEvent(event: KeyEvent?): Boolean {
                    if (event?.keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP) {
                        dismiss()
                        onGoBackSafe()
                        return true
                    }
                    return super.dispatchKeyEvent(event)
                }
            }.apply {
                setBackgroundColor(Color.parseColor("#FA060B18"))
                isFillViewport = true
                isFocusableInTouchMode = true
                alpha = 0f
            }

            val content = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(22), dp(56), dp(22), dp(36))
            }

            val badge = TextView(context).apply {
                text = if (isBlock) {
                    "DANGER • ФИШИНГ • ${result.riskPercent}%"
                } else {
                    "SUSPICIOUS • ПОДОЗРИТЕЛЬНО • ${result.riskPercent}%"
                }
                setTextColor(Color.parseColor(accentHex))
                textSize = 12.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                setPadding(dp(16), dp(8), dp(16), dp(8))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(tintHex))
                    cornerRadius = dp(999).toFloat()
                    setStroke(dp(1), Color.parseColor(accentHex))
                }
            }
            content.addView(badge)

            val title = TextView(context).apply {
                text = "Доступ заблокирован"
                setTextColor(Color.parseColor("#F8FAFC"))
                textSize = 23f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                setPadding(0, dp(20), 0, dp(4))
            }
            content.addView(title)

            val subtitleBrand = TextView(context).apply {
                text = "Qalqan AI • Локальный ИИ"
                setTextColor(Color.parseColor("#94A3B8"))
                textSize = 12.5f
                gravity = Gravity.CENTER
                setPadding(0, 0, 0, dp(10))
            }
            content.addView(subtitleBrand)

            val domainView = TextView(context).apply {
                text = result.domain
                setTextColor(Color.parseColor("#FCA5A5"))
                textSize = 15f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                gravity = Gravity.CENTER
                setPadding(0, 0, 0, dp(20))
            }
            content.addView(domainView)

            val card = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(16), dp(18), dp(16))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#FF101B33"))
                    cornerRadius = dp(14).toFloat()
                    setStroke(dp(1), Color.parseColor(accentHex))
                }
            }

            val aiHeader = TextView(context).apply {
                text = "ВЕРДИКТ QALQAN AI"
                setTextColor(Color.parseColor("#38BDF8"))
                textSize = 11.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }
            card.addView(aiHeader)

            val summaryView = TextView(context).apply {
                text = result.shortSummary.ifBlank { "Сайт маскируется под официальный ресурс для кражи ваших данных." }
                setTextColor(Color.parseColor("#F8FAFC"))
                textSize = 14.5f
                setPadding(0, dp(8), 0, dp(10))
            }
            card.addView(summaryView)

            val detectedItems = mutableListOf<String>()
            if (result.formsDetected.hasCardField) detectedItems.add("Карта / CVV")
            if (result.formsDetected.hasPasswordField) detectedItems.add("Пароль")
            if (result.formsDetected.hasOtpSmsField) detectedItems.add("SMS-код")
            if (detectedItems.isNotEmpty()) {
                val formAlert = TextView(context).apply {
                    text = "Обнаружены формы: ${detectedItems.joinToString(" • ")}"
                    setTextColor(Color.parseColor("#F59E0B"))
                    textSize = 12.5f
                    setTypeface(null, Typeface.BOLD)
                    setPadding(0, 0, 0, dp(8))
                }
                card.addView(formAlert)
            }

            if (result.reasons.isNotEmpty()) {
                val reasonsText = TextView(context).apply {
                    text = result.reasons.take(4).joinToString("\n") { "• $it" }
                    setTextColor(Color.parseColor("#CBD5E1"))
                    textSize = 12.5f
                }
                card.addView(reasonsText)
            }

            content.addView(
                card,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(20) }
            )

            val safeBtn = Button(context).apply {
                text = "Назад в безопасность"
                setTextColor(Color.parseColor("#060B18"))
                textSize = 15f
                isAllCaps = false
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(20), dp(14), dp(20), dp(14))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#10B981"))
                    cornerRadius = dp(10).toFloat()
                }
                setOnClickListener {
                    dismiss()
                    onGoBackSafe()
                }
            }
            content.addView(
                safeBtn,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(12) }
            )

            val bypassBtn = Button(context).apply {
                text = "Открыть всё равно (на свой риск)"
                setTextColor(Color.parseColor("#94A3B8"))
                textSize = 12.5f
                isAllCaps = false
                setBackgroundColor(Color.TRANSPARENT)
                setOnClickListener {
                    dismiss()
                    onAllowAnyway()
                }
            }
            content.addView(bypassBtn)

            root.addView(content)

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            )

            runCatching {
                windowManager.addView(root, params)
                activeView = root
                root.animate().alpha(1f).setDuration(200L).start()
            }
        }
    }

    /**
     * Real-time floating Red Scam Alert rendered right over WhatsApp, SMS, or Home screen
     * when Sentra AI detects a fake 1414, social engineering, or .APK threat.
     */
    fun showSmsScamOverlay(
        title: String,
        sourceLabel: String,
        riskPercent: Int,
        explanation: String,
        reasons: List<String>,
        shareText: String,
        onDismissed: (() -> Unit)? = null
    ) {
        if (!Settings.canDrawOverlays(context)) return
        mainHandler.post {
            removeActiveImmediate()

            val isCritical = riskPercent >= 75
            val accentHex = if (isCritical) "#EF4444" else "#F59E0B"
            val badgeBgHex = if (isCritical) "#2EEF4444" else "#2EF59E0B"

            val card = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(14), dp(16), dp(14))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#FA0B1324"))
                    cornerRadius = dp(16).toFloat()
                    setStroke(dp(2), Color.parseColor(accentHex))
                }
                elevation = dp(12).toFloat()
                alpha = 0f
                translationY = -dp(28).toFloat()
            }

            val topRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val badge = TextView(context).apply {
                text = if (isCritical) "АЛАЯҚТЫҚ / SCAM • $riskPercent%" else "КҮДІКТІ • $riskPercent%"
                setTextColor(Color.parseColor(accentHex))
                textSize = 11.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(badgeBgHex))
                    cornerRadius = dp(999).toFloat()
                    setStroke(dp(1), Color.parseColor(accentHex))
                }
            }
            val srcTag = TextView(context).apply {
                text = "  $sourceLabel • Qalqan AI"
                setTextColor(Color.parseColor("#94A3B8"))
                textSize = 11f
                setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
            }
            topRow.addView(badge)
            topRow.addView(srcTag)
            card.addView(topRow)

            val titleTv = TextView(context).apply {
                text = title
                setTextColor(Color.parseColor("#F8FAFC"))
                textSize = 15.5f
                setTypeface(null, Typeface.BOLD)
                setPadding(0, dp(8), 0, dp(4))
            }
            card.addView(titleTv)

            val expTv = TextView(context).apply {
                text = explanation.ifBlank {
                    "Обнаружены признаки мошенничества! Никому не сообщайте SMS-коды и не переходите по ссылкам."
                }
                setTextColor(Color.parseColor("#E2E8F0"))
                textSize = 13f
                setPadding(0, 0, 0, dp(6))
            }
            card.addView(expTv)

            if (reasons.isNotEmpty()) {
                val rTv = TextView(context).apply {
                    text = reasons.take(2).joinToString("\n") { "• $it" }
                    setTextColor(Color.parseColor("#FCA5A5"))
                    textSize = 11.5f
                    setPadding(0, 0, 0, dp(10))
                }
                card.addView(rTv)
            }

            val btnRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
            }

            val closeBtn = Button(context).apply {
                text = "Закрыть"
                setTextColor(Color.parseColor("#060B18"))
                textSize = 12.5f
                isAllCaps = false
                setTypeface(null, Typeface.BOLD)
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(accentHex))
                    cornerRadius = dp(10).toFloat()
                }
                setOnClickListener {
                    onDismissed?.invoke()
                    dismiss()
                }
            }

            val detailsBtn = Button(context).apply {
                text = "Подробнее"
                setTextColor(Color.parseColor("#38BDF8"))
                textSize = 12.5f
                isAllCaps = false
                setTypeface(null, Typeface.BOLD)
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#162442"))
                    cornerRadius = dp(10).toFloat()
                    setStroke(dp(1), Color.parseColor("#38BDF8"))
                }
                setOnClickListener {
                    dismiss()
                    val intent = Intent(context, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        putExtra("inspect_sms_text", shareText)
                    }
                    runCatching { context.startActivity(intent) }
                }
            }

            val call102Btn = Button(context).apply {
                text = "102"
                setTextColor(Color.parseColor("#F8FAFC"))
                textSize = 12.5f
                isAllCaps = false
                setTypeface(null, Typeface.BOLD)
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#1E293B"))
                    cornerRadius = dp(10).toFloat()
                    setStroke(dp(1), Color.parseColor("#475569"))
                }
                setOnClickListener {
                    dismiss()
                    val dial = Intent(Intent.ACTION_DIAL, Uri.parse("tel:102")).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    runCatching { context.startActivity(dial) }
                }
            }

            btnRow.addView(
                closeBtn,
                LinearLayout.LayoutParams(0, dp(38), 1f).apply { rightMargin = dp(6) }
            )
            btnRow.addView(
                detailsBtn,
                LinearLayout.LayoutParams(0, dp(38), 1f).apply { rightMargin = dp(6) }
            )
            btnRow.addView(
                call102Btn,
                LinearLayout.LayoutParams(dp(64), dp(38))
            )
            card.addView(btnRow)

            val wrapper = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(38), dp(12), dp(8))
                addView(
                    card,
                    LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                )
            }

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            }

            runCatching {
                windowManager.addView(wrapper, params)
                activeView = wrapper
                card.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .setDuration(240L)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
                val runnable = Runnable { dismiss() }
                dismissRunnable = runnable
                mainHandler.postDelayed(runnable, 18000L)
            }
        }
    }

    private fun removeActiveImmediate() {
        dismissRunnable?.let { mainHandler.removeCallbacks(it) }
        dismissRunnable = null
        activeView?.let { v ->
            runCatching { windowManager.removeView(v) }
            activeView = null
        }
    }
}
