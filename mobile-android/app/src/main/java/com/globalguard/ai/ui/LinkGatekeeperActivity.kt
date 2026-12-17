package com.globalguard.ai.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.globalguard.ai.GlobalGuardApp
import com.globalguard.ai.data.MobileCheckUrlResponse
import com.globalguard.ai.data.ShieldPrefs
import com.globalguard.ai.service.ChromeUrlAccessibilityService
import com.globalguard.ai.ui.components.PulsingShieldEmblem
import com.globalguard.ai.ui.components.UnifiedVerdictCard
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.GlobalGuardTheme
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Layer 1: Link Gatekeeper Activity.
 * Intercepts tapped links from WhatsApp, Telegram, SMS, and Gmail BEFORE Chrome loads them.
 */
class LinkGatekeeperActivity : ComponentActivity() {

    private val incomingUrlState = mutableStateOf("")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialUrl = intent?.dataString?.trim().orEmpty()
        if (initialUrl.isEmpty()) {
            finish()
            return
        }
        if (!ShieldPrefs.isMasterShieldEnabled(this)) {
            openExternalBrowserExcludingSelf(initialUrl)
            return
        }
        incomingUrlState.value = initialUrl

        val repo = (application as GlobalGuardApp).repository

        setContent {
            GlobalGuardTheme {
                val activeUrl = incomingUrlState.value
                GatekeeperScreen(
                    incomingUrl = activeUrl,
                    onCheckUrl = { repo.checkUrl(activeUrl, source = "link_gatekeeper") },
                    onOpenInBrowser = { openExternalBrowserExcludingSelf(activeUrl) },
                    onReport = { reason -> repo.reportThreat(activeUrl, "url", reason) },
                    onClose = { finish() }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        ChromeUrlAccessibilityService.dismissActiveOverlay()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val nextUrl = intent.dataString?.trim().orEmpty()
        if (nextUrl.isNotEmpty()) {
            incomingUrlState.value = nextUrl
        }
    }

    private fun openExternalBrowserExcludingSelf(url: String) {
        val uri = Uri.parse(url)
        val preferredBrowsers = listOf(
            "com.android.chrome",
            "com.brave.browser",
            "com.sec.android.app.sbrowser",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.opera.browser"
        )
        val baseIntent = Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)
        val candidates = packageManager.queryIntentActivities(baseIntent, 0)
            .mapNotNull { it.activityInfo?.packageName }
            .filter { it != packageName }

        val targetPkg = preferredBrowsers.firstOrNull { it in candidates } ?: candidates.firstOrNull()
        if (targetPkg != null) {
            val launch = Intent(Intent.ACTION_VIEW, uri).apply {
                setPackage(targetPkg)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { startActivity(launch) }
        }
        finish()
    }
}

@Composable
private fun GatekeeperScreen(
    incomingUrl: String,
    onCheckUrl: suspend () -> Result<MobileCheckUrlResponse>,
    onOpenInBrowser: () -> Unit,
    onReport: suspend (String) -> Result<*>,
    onClose: () -> Unit
) {
    var loading by remember { mutableStateOf(true) }
    var result by remember { mutableStateOf<MobileCheckUrlResponse?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var reported by remember { mutableStateOf(false) }
    var autoOpenProgress by remember { mutableFloatStateOf(0f) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(incomingUrl) {
        loading = true
        result = null
        errorMsg = null
        reported = false
        autoOpenProgress = 0f
        val res = onCheckUrl()
        loading = false
        res.onSuccess {
            result = it
            if (it.action == "allow" && it.riskPercent <= 15) {
                val steps = 18
                for (i in 1..steps) {
                    delay(100)
                    autoOpenProgress = i / steps.toFloat()
                }
                onOpenInBrowser()
            }
        }.onFailure {
            errorMsg = it.message ?: "Не удалось проверить ссылку"
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = BgDark) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            if (loading) {
                PulsingShieldEmblem(active = false, size = 88.dp)
                Spacer(modifier = Modifier.height(18.dp))
                Text(
                    text = "Sentra AI проверяет ссылку...",
                    color = TextPrimary,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = incomingUrl.take(90),
                    color = CyanAccent,
                    fontSize = 12.5.sp,
                    fontFamily = FontFamily.Monospace,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(20.dp))
                CircularProgressIndicator(color = CyanAccent, strokeWidth = 2.5.dp)
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = "Инспекция адреса, HTML-форм и подлинности бренда (Локальный ИИ)",
                    color = TextMuted,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )
            } else if (result != null) {
                val r = result!!
                val isSafe = r.action == "allow"
                val badgeLabel = when (r.action) {
                    "block" -> "DANGER • ФИШИНГ"
                    "warn" -> "SUSPICIOUS • ПОДОЗРИТЕЛЬНО"
                    else -> "SAFE • БЕЗОПАСНО"
                }

                UnifiedVerdictCard(
                    actionOrVerdict = r.action,
                    badgeLabel = badgeLabel,
                    riskPercent = r.riskPercent,
                    targetTitle = r.domain,
                    explanation = r.shortSummary,
                    signals = r.reasons,
                    technicalProof = listOf(
                        "Домен" to r.domain,
                        "Протокол" to if (r.sanitizedUrl.startsWith("https://")) "HTTPS (TLS)" else "HTTP",
                        "Движок" to "Локальный ИИ",
                        "Действие" to r.action.uppercase()
                    ),
                    formsDetected = r.formsDetected
                )

                Spacer(modifier = Modifier.height(18.dp))

                if (isSafe) {
                    if (autoOpenProgress > 0f) {
                        Text("Открываем браузер...", color = SafeGreen, fontSize = 12.sp)
                        Spacer(modifier = Modifier.height(6.dp))
                        LinearProgressIndicator(
                            progress = { autoOpenProgress },
                            modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)),
                            color = SafeGreen,
                            trackColor = CardBorder,
                            strokeCap = StrokeCap.Round
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                    }
                    Button(
                        onClick = onOpenInBrowser,
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = SafeGreen),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Outlined.OpenInBrowser, contentDescription = null, tint = BgDark)
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Открыть в браузере", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = BgDark)
                    }
                } else {
                    Button(
                        onClick = onClose,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = SafeGreen),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Outlined.Shield, contentDescription = null, tint = BgDark)
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Закрыть и защитить", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = BgDark)
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            if (!reported) {
                                scope.launch {
                                    onReport(r.shortSummary)
                                    reported = true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, WarnAmber.copy(alpha = 0.5f))
                    ) {
                        Icon(Icons.Outlined.Flag, contentDescription = null, tint = WarnAmber)
                        Spacer(modifier = Modifier.size(8.dp))
                        Text(
                            text = if (reported) "Жалоба отправлена в SOC" else "Пожаловаться в Sentra SOC",
                            color = TextPrimary,
                            fontSize = 13.5.sp
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    TextButton(onClick = onOpenInBrowser) {
                        Text("Открыть всё равно (на свой риск)", color = TextMuted, fontSize = 12.5.sp)
                    }
                }
            } else {
                Text(
                    text = "Ошибка проверки: ${errorMsg ?: "Нет сети"}",
                    color = WarnAmber,
                    fontSize = 15.sp,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(onClick = onClose, shape = RoundedCornerShape(10.dp)) { Text("Закрыть") }
                    Button(
                        onClick = onOpenInBrowser,
                        colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Открыть в браузере", color = BgDark, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}
