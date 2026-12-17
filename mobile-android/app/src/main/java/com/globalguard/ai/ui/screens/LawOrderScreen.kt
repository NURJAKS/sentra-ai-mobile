package com.globalguard.ai.ui.screens

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.speech.RecognizerIntent
import android.view.View
import android.view.ViewGroup
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AddLocationAlt
import androidx.compose.material.icons.outlined.Call
import androidx.compose.material.icons.outlined.LocationOn
import androidx.compose.material.icons.outlined.Mic
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.SupportAgent
import androidx.compose.material.icons.outlined.ThumbUp
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.HazardZoneItem
import com.globalguard.ai.data.KzFraudAssistantResponse
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CardDark
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.IndigoAccent
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.TextSecondary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.launch

@Composable
private fun GuardCard(
    borderColor: Color = CardBorder,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(CardDark)
            .border(1.dp, borderColor, RoundedCornerShape(14.dp))
            .padding(14.dp),
        content = content
    )
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun LawOrderScreen(repository: GlobalGuardRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    // 0 = Қазақша анти-алаяқ көмекші, 1 = Қауіпті учаскелер картасы
    var mode by remember { mutableIntStateOf(0) }

    // Kazakh Assistant states
    var callerInput by remember { mutableStateOf("") }
    var questionInput by remember { mutableStateOf("") }
    var isAskingKz by remember { mutableStateOf(false) }
    var kzResult by remember { mutableStateOf<KzFraudAssistantResponse?>(null) }
    var kzError by remember { mutableStateOf<String?>(null) }

    // Hazard Map states
    var hazards by remember { mutableStateOf<List<HazardZoneItem>>(emptyList()) }
    var mapReloadKey by remember { mutableIntStateOf(0) }
    var showAddForm by remember { mutableStateOf(false) }
    var newTitle by remember { mutableStateOf("") }
    var newAddress by remember { mutableStateOf("Қызылорда, Абай даңғылы") }
    var newDesc by remember { mutableStateOf("") }
    var newCategory by remember { mutableStateOf("street_danger") }
    var isSubmittingHazard by remember { mutableStateOf(false) }

    fun loadHazards() {
        scope.launch {
            repository.getHazardZones().onSuccess { resp ->
                hazards = resp.items
            }
        }
    }

    LaunchedEffect(mode) {
        if (mode == 1 && hazards.isEmpty()) {
            loadHazards()
        }
    }

    fun askKz(scenario: String? = null, overrideQ: String? = null) {
        val q = (overrideQ ?: questionInput).trim()
        if (q.isBlank() && scenario == null) return
        if (overrideQ != null) questionInput = overrideQ
        scope.launch {
            isAskingKz = true
            kzError = null
            repository.askKzFraudAssistant(
                question = q,
                callerNumber = callerInput.trim(),
                scenario = scenario
            ).onSuccess { res ->
                kzResult = res
            }.onFailure { err ->
                kzError = "Қате: ${err.message ?: "Желі байланысын тексеріңіз"}"
            }
            isAskingKz = false
        }
    }

    // Native Android Kazakh Speech-to-Text launcher (kk-KZ)
    val voiceLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            val spoken = res.data
                ?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS)
                ?.firstOrNull()
            if (!spoken.isNullOrBlank()) {
                questionInput = spoken
                askKz(scenario = null, overrideQ = spoken)
            }
        }
    }

    fun launchKazakhVoice() {
        try {
            val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
                putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                putExtra(RecognizerIntent.EXTRA_LANGUAGE, "kk-KZ")
                putExtra(RecognizerIntent.EXTRA_PROMPT, "Қазақша сұрағыңызды немесе қоңырау мазмұнын айтыңыз...")
            }
            voiceLauncher.launch(intent)
        } catch (_: Exception) {
            Toast.makeText(context, "Дауысты тану қолжетімсіз — мәтінмен жазыңыз", Toast.LENGTH_SHORT).show()
        }
    }

    fun dialNumber(num: String) {
        try {
            val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:$num"))
            context.startActivity(intent)
        } catch (_: Exception) {
            Toast.makeText(context, "Нөмір: $num", Toast.LENGTH_SHORT).show()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 2-mode Law & Order toggle
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = mode == 0,
                onClick = { mode = 0 },
                label = {
                    Text(
                        "Қазақша көмекші",
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp,
                        maxLines = 1
                    )
                },
                leadingIcon = {
                    Icon(Icons.Outlined.SupportAgent, contentDescription = null, modifier = Modifier.size(16.dp))
                },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = CyanAccent.copy(alpha = 0.16f),
                    selectedLabelColor = CyanAccent,
                    selectedLeadingIconColor = CyanAccent,
                    containerColor = CardDark,
                    labelColor = TextSecondary
                ),
                border = FilterChipDefaults.filterChipBorder(
                    enabled = true,
                    selected = mode == 0,
                    borderColor = CardBorder,
                    selectedBorderColor = CyanAccent.copy(alpha = 0.6f)
                ),
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = mode == 1,
                onClick = { mode = 1 },
                label = {
                    Text(
                        "Қауіпті карта",
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp,
                        maxLines = 1
                    )
                },
                leadingIcon = {
                    Icon(Icons.Outlined.LocationOn, contentDescription = null, modifier = Modifier.size(16.dp))
                },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = DangerRed.copy(alpha = 0.16f),
                    selectedLabelColor = DangerRed,
                    selectedLeadingIconColor = DangerRed,
                    containerColor = CardDark,
                    labelColor = TextSecondary
                ),
                border = FilterChipDefaults.filterChipBorder(
                    enabled = true,
                    selected = mode == 1,
                    borderColor = CardBorder,
                    selectedBorderColor = DangerRed.copy(alpha = 0.6f)
                ),
                modifier = Modifier.weight(1f)
            )
        }

        if (mode == 0) {
            // ==================== MODE 0: KAZAKH PHONE-FRAUD ASSISTANT ====================
            GuardCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Телефон алаяқтығынан қазақша көмекші",
                            color = TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        Text(
                            text = "Күдікті қоңырау шалса — жазыңыз немесе дауыспен айтыңыз",
                            color = TextMuted,
                            fontSize = 11.5.sp
                        )
                    }
                    StatusPillBadge("ҚАЗ • ИИ", SafeGreen)
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = callerInput,
                    onValueChange = { callerInput = it },
                    placeholder = { Text("Қоңырау нөмірі (міндетті емес: +7 707...)", color = TextMuted, fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = CyanAccent,
                        unfocusedBorderColor = CardBorder,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary,
                        focusedContainerColor = BgDark,
                        unfocusedContainerColor = BgDark
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(8.dp))

                OutlinedTextField(
                    value = questionInput,
                    onValueChange = { questionInput = it },
                    placeholder = {
                        Text(
                            "Мысалы: Маған 1414-тен хабарласып SMS код сұрады, не істеймін?",
                            color = TextMuted,
                            fontSize = 12.sp
                        )
                    },
                    minLines = 3,
                    maxLines = 5,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = CyanAccent,
                        unfocusedBorderColor = CardBorder,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary,
                        focusedContainerColor = BgDark,
                        unfocusedContainerColor = BgDark
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { launchKazakhVoice() },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = IndigoAccent, contentColor = TextPrimary),
                        modifier = Modifier.weight(0.42f).height(44.dp),
                        contentPadding = PaddingValues(horizontal = 8.dp)
                    ) {
                        Icon(Icons.Outlined.Mic, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(5.dp))
                        Text("Дауыс", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    Button(
                        onClick = { askKz(scenario = null) },
                        enabled = !isAskingKz && questionInput.isNotBlank(),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = CyanAccent, contentColor = BgDark),
                        modifier = Modifier.weight(0.58f).height(44.dp)
                    ) {
                        if (isAskingKz) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = BgDark)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Талдау...", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        } else {
                            Icon(Icons.Outlined.Shield, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Тексеру (ҚАЗ)", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Text("Жиі кездесетін алаяқтық қоңыраулар:", color = TextMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(6.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            askKz(
                                scenario = "fake_1414_call",
                                overrideQ = "Маған 1414 және банктен хабарласып, несие рәсімделді, SMS кодты айт деді"
                            )
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.5f)),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("1414 / SMS код", color = DangerRed, fontSize = 11.sp, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = {
                            askKz(
                                scenario = "fake_police_accident",
                                overrideQ = "Полициядан хабарласып, туысың апатқа түсті, шұғыл ақша керек деді"
                            )
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.5f)),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Туысың апатта", color = DangerRed, fontSize = 11.sp, maxLines = 1)
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            askKz(
                                scenario = "anydesk_remote",
                                overrideQ = "Банк менеджері қорғаныс үшін AnyDesk / RustDesk орнат деді"
                            )
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, WarnAmber.copy(alpha = 0.6f)),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("AnyDesk / RustDesk", color = WarnAmber, fontSize = 11.sp, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = {
                            askKz(
                                scenario = "safe_bank_check",
                                overrideQ = "Банк ресми қосымшада хабарламаны көруді сұрады, код сұраған жоқ"
                            )
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, SafeGreen.copy(alpha = 0.5f)),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Қауіпсіз тексеру", color = SafeGreen, fontSize = 11.sp, maxLines = 1)
                    }
                }
            }

            if (!kzError.isNullOrBlank()) {
                GuardCard(borderColor = DangerRed.copy(alpha = 0.6f)) {
                    Text(kzError ?: "", color = DangerRed, fontSize = 12.5.sp)
                }
            }

            kzResult?.let { res ->
                val accent = if (res.isFraud) DangerRed else SafeGreen
                GuardCard(borderColor = accent.copy(alpha = 0.7f)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPillBadge(
                            text = if (res.isFraud) "АЛАЯҚТЫҚ • ${res.riskPercent}%" else "ҚАУІП ТӨМЕН • ${res.riskPercent}%",
                            color = accent
                        )
                        if (res.familyAlertSent) {
                            StatusPillBadge("Отбасыға SOS ✓", CyanAccent)
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = res.verdictTitle,
                        color = accent,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 15.sp
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = res.answerKk,
                        color = TextPrimary,
                        fontSize = 13.sp,
                        lineHeight = 19.sp
                    )

                    if (res.stepsKk.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(
                            text = "Қазір не істеу керек:",
                            color = CyanAccent,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.5.sp
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        res.stepsKk.forEachIndexed { idx, step ->
                            Text(
                                text = "${idx + 1}. $step",
                                color = TextSecondary,
                                fontSize = 12.sp,
                                lineHeight = 17.sp,
                                modifier = Modifier.padding(bottom = 3.dp)
                            )
                        }
                    }

                    if (res.redFlagsKk.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "Алаяқтық белгілері:",
                            color = WarnAmber,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                        res.redFlagsKk.forEach { flag ->
                            Text(
                                text = "• $flag",
                                color = TextMuted,
                                fontSize = 11.5.sp,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { dialNumber("102") },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = DangerRed, contentColor = TextPrimary),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Outlined.Call, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(modifier = Modifier.width(5.dp))
                            Text("102 Полиция", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = { dialNumber("1414") },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, CyanAccent.copy(alpha = 0.6f)),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Outlined.Call, contentDescription = null, modifier = Modifier.size(15.dp), tint = CyanAccent)
                            Spacer(modifier = Modifier.width(5.dp))
                            Text("1414 eGov", color = CyanAccent, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                }
            }
        } else {
            // ==================== MODE 1: INTERACTIVE DANGER ZONES MAP ====================
            GuardCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Қауіпті учаскелер картасы",
                            color = TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        Text(
                            text = "Қызылорда • Қауіпті көше, жалған QR және телефон алаяқтығы",
                            color = TextMuted,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            mapReloadKey++
                            loadHazards()
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, CardBorder),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(15.dp), tint = CyanAccent)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Embedded interactive Leaflet map centered on Kyzylorda (software layer fixes Mali GPU EGL black screen)
                AndroidView(
                    factory = { ctx ->
                        WebView(ctx).apply {
                            layoutParams = ViewGroup.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                ViewGroup.LayoutParams.MATCH_PARENT
                            )
                            setLayerType(View.LAYER_TYPE_SOFTWARE, null)
                            setBackgroundColor(android.graphics.Color.parseColor("#060B18"))
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.loadsImagesAutomatically = true
                            settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
                            settings.cacheMode = WebSettings.LOAD_DEFAULT
                            settings.userAgentString =
                                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
                            webChromeClient = WebChromeClient()
                            webViewClient = WebViewClient()
                            setOnTouchListener { v, _ ->
                                v.parent?.requestDisallowInterceptTouchEvent(true)
                                false
                            }
                            loadUrl(com.globalguard.ai.BuildConfig.MAP_URL)
                        }
                    },
                    update = { webView ->
                        if (mapReloadKey > 0) {
                            webView.reload()
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(340.dp)
                        .border(1.dp, CardBorder)
                )

                Spacer(modifier = Modifier.height(10.dp))

                Button(
                    onClick = { showAddForm = !showAddForm },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = CyanAccent, contentColor = BgDark),
                    modifier = Modifier.fillMaxWidth().height(42.dp)
                ) {
                    Icon(Icons.Outlined.AddLocationAlt, contentDescription = null, modifier = Modifier.size(17.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (showAddForm) "Форманы жабу" else "Қауіпті учаскені хабарлау (+)",
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                }

                AnimatedVisibility(visible = showAddForm) {
                    Column(
                        modifier = Modifier.padding(top = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = newTitle,
                            onValueChange = { newTitle = it },
                            placeholder = { Text("Атауы (мысалы: Жарық жоқ өткел / Жалған QR)", color = TextMuted, fontSize = 12.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = CyanAccent,
                                unfocusedBorderColor = CardBorder,
                                focusedTextColor = TextPrimary,
                                unfocusedTextColor = TextPrimary,
                                focusedContainerColor = BgDark,
                                unfocusedContainerColor = BgDark
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                "street_danger" to "Көше",
                                "qr_fraud" to "Жалған QR",
                                "phone_scam" to "Алаяқтық"
                            ).forEach { (catKey, label) ->
                                FilterChip(
                                    selected = newCategory == catKey,
                                    onClick = { newCategory = catKey },
                                    label = { Text(label, fontSize = 11.sp) },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                        OutlinedTextField(
                            value = newAddress,
                            onValueChange = { newAddress = it },
                            placeholder = { Text("Мекенжайы", color = TextMuted, fontSize = 12.sp) },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = CyanAccent,
                                unfocusedBorderColor = CardBorder,
                                focusedTextColor = TextPrimary,
                                unfocusedTextColor = TextPrimary,
                                focusedContainerColor = BgDark,
                                unfocusedContainerColor = BgDark
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = newDesc,
                            onValueChange = { newDesc = it },
                            placeholder = { Text("Қысқаша сипаттамасы...", color = TextMuted, fontSize = 12.sp) },
                            minLines = 2,
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = CyanAccent,
                                unfocusedBorderColor = CardBorder,
                                focusedTextColor = TextPrimary,
                                unfocusedTextColor = TextPrimary,
                                focusedContainerColor = BgDark,
                                unfocusedContainerColor = BgDark
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = {
                                if (newTitle.isBlank()) return@Button
                                scope.launch {
                                    isSubmittingHazard = true
                                    val jitterLat = 44.846 + ((Math.random() - 0.5) * 0.014)
                                    val jitterLng = 65.488 + ((Math.random() - 0.5) * 0.018)
                                    repository.createHazardZone(
                                        title = newTitle.trim(),
                                        category = newCategory,
                                        address = newAddress.trim(),
                                        lat = jitterLat,
                                        lng = jitterLng,
                                        description = newDesc.trim()
                                    ).onSuccess {
                                        newTitle = ""
                                        newDesc = ""
                                        showAddForm = false
                                        mapReloadKey++
                                        loadHazards()
                                        Toast.makeText(context, "Картаға қосылды ✓", Toast.LENGTH_SHORT).show()
                                    }.onFailure { err ->
                                        Toast.makeText(context, "Қате: ${err.message}", Toast.LENGTH_SHORT).show()
                                    }
                                    isSubmittingHazard = false
                                }
                            },
                            enabled = !isSubmittingHazard && newTitle.isNotBlank(),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = DangerRed, contentColor = TextPrimary),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (isSubmittingHazard) "Жіберілуде..." else "Картаға жариялау", fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }

            // Recent danger hotspots list
            hazards.take(8).forEach { hz ->
                val badgeColor = when (hz.category) {
                    "qr_fraud" -> WarnAmber
                    "phone_scam" -> IndigoAccent
                    else -> DangerRed
                }
                val catLabel = when (hz.category) {
                    "qr_fraud" -> "Жалған QR"
                    "phone_scam" -> "Телефон алаяқтығы"
                    else -> "Қауіпті учаске"
                }
                GuardCard(borderColor = badgeColor.copy(alpha = 0.4f)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPillBadge(catLabel, badgeColor)
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    repository.confirmHazardZone(hz.id).onSuccess {
                                        loadHazards()
                                        Toast.makeText(context, "Расталды (+1)", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, CardBorder),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                        ) {
                            Icon(Icons.Outlined.ThumbUp, contentDescription = null, modifier = Modifier.size(13.dp), tint = CyanAccent)
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("${hz.reportsCount}", color = CyanAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(hz.title, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    if (hz.address.isNotBlank()) {
                        Text(hz.address, color = CyanAccent, fontSize = 11.5.sp)
                    }
                    if (hz.description.isNotBlank()) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(hz.description, color = TextSecondary, fontSize = 12.sp, lineHeight = 17.sp)
                    }
                }
            }
        }
    }
}
