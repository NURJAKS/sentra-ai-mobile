package com.globalguard.ai.ui.screens

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Clear
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.MobileCheckUrlResponse
import com.globalguard.ai.data.MobileSmsCheckResponse
import com.globalguard.ai.ui.components.GlassCard
import com.globalguard.ai.ui.components.QrScannerDialog
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.components.UnifiedVerdictCard
import com.globalguard.ai.ui.components.verdictAccentColor
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.FocusBorder
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.TextSecondary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.launch

@Composable
fun ScannerScreen(
    repository: GlobalGuardRepository,
    initialInspectUrl: String? = null,
    initialInspectSms: String? = null
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    // 0 = Site & QR Scanner, 1 = SMS / 1414 Social Engineering Scanner
    var scannerMode by remember {
        mutableIntStateOf(if (!initialInspectSms.isNullOrBlank() && initialInspectUrl.isNullOrBlank()) 1 else 0)
    }

    // URL / QR state
    var urlInput by remember { mutableStateOf(initialInspectUrl ?: "") }
    var checkingUrl by remember { mutableStateOf(false) }
    var checkResult by remember { mutableStateOf<MobileCheckUrlResponse?>(null) }
    var checkError by remember { mutableStateOf<String?>(null) }
    var reportedCurrent by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }

    // SMS / 1414 state
    var smsSenderInput by remember { mutableStateOf("") }
    var smsTextInput by remember { mutableStateOf(initialInspectSms ?: "") }
    var checkingSms by remember { mutableStateOf(false) }
    var smsResult by remember { mutableStateOf<MobileSmsCheckResponse?>(null) }
    var smsError by remember { mutableStateOf<String?>(null) }
    var reportedSms by remember { mutableStateOf(false) }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            showQrScanner = true
        } else {
            Toast.makeText(context, "Разрешите доступ к камере для QR-сканера", Toast.LENGTH_SHORT).show()
        }
    }

    fun openQrCamera() {
        val granted = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.CAMERA
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            showQrScanner = true
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    fun runScan(targetUrl: String) {
        val trimmed = targetUrl.trim()
        if (trimmed.isEmpty()) return
        checkingUrl = true
        checkError = null
        reportedCurrent = false
        scope.launch {
            val res = repository.checkUrl(trimmed, source = "manual", forceRefresh = true)
            checkingUrl = false
            res.onSuccess {
                checkResult = it
            }.onFailure {
                checkError = it.message ?: "Нет подключения к серверу"
            }
        }
    }

    fun runSmsScan(sender: String, body: String, source: String = "manual") {
        val trimmedBody = body.trim()
        if (trimmedBody.isEmpty()) return
        checkingSms = true
        smsError = null
        reportedSms = false
        scope.launch {
            val res = repository.checkSms(sender = sender, message = trimmedBody, appSource = source)
            checkingSms = false
            res.onSuccess {
                smsResult = it
            }.onFailure {
                smsError = it.message ?: "Не удалось проверить сообщение"
            }
        }
    }

    LaunchedEffect(initialInspectUrl) {
        if (!initialInspectUrl.isNullOrBlank()) {
            scannerMode = 0
            urlInput = initialInspectUrl
            runScan(initialInspectUrl)
        }
    }

    LaunchedEffect(initialInspectSms) {
        if (!initialInspectSms.isNullOrBlank()) {
            scannerMode = 1
            smsTextInput = initialInspectSms
            runSmsScan(smsSenderInput, initialInspectSms, source = "share")
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 2-Mode Switcher: Site/QR vs SMS/1414
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("Сайт и QR-код", "СМС / Фейк 1414").forEachIndexed { idx, label ->
                FilterChip(
                    selected = scannerMode == idx,
                    onClick = { scannerMode = idx },
                    label = { Text(label, fontSize = 12.sp, fontWeight = FontWeight.SemiBold) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = CyanAccent.copy(alpha = 0.14f),
                        selectedLabelColor = CyanAccent,
                        labelColor = TextMuted
                    ),
                    border = FilterChipDefaults.filterChipBorder(
                        enabled = true,
                        selected = scannerMode == idx,
                        borderColor = CardBorder,
                        selectedBorderColor = FocusBorder
                    )
                )
            }
        }

        if (scannerMode == 0) {
            // Manual Site & Forms Scanner Card
            GlassCard(cornerRadius = 14.dp) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                            Text(
                                text = "ИИ-сканер сайтов и форм",
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = "Анализ URL, HTML-форм карт/паролей и подделок",
                                color = TextMuted,
                                fontSize = 12.sp
                            )
                        }
                        StatusPillBadge("Локальный ИИ", CyanAccent)
                    }

                    Spacer(modifier = Modifier.height(14.dp))
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        placeholder = {
                            Text(
                                "https://example.com",
                                color = TextMuted,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 13.sp
                            )
                        },
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        trailingIcon = {
                            Row {
                                if (urlInput.isNotEmpty()) {
                                    IconButton(onClick = { urlInput = ""; checkResult = null; checkError = null }) {
                                        Icon(Icons.Outlined.Clear, contentDescription = "Очистить", tint = TextMuted, modifier = Modifier.size(18.dp))
                                    }
                                }
                                IconButton(onClick = { openQrCamera() }) {
                                    Icon(Icons.Outlined.QrCodeScanner, contentDescription = "Сканировать QR", tint = CyanAccent, modifier = Modifier.size(19.dp))
                                }
                                IconButton(
                                    onClick = {
                                        val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clip = cb.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim()
                                        if (!clip.isNullOrEmpty()) urlInput = clip
                                    }
                                ) {
                                    Icon(Icons.Outlined.ContentPaste, contentDescription = "Вставить", tint = TextSecondary, modifier = Modifier.size(18.dp))
                                }
                            }
                        },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = FocusBorder,
                            unfocusedBorderColor = CardBorder,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                            focusedContainerColor = BgDark,
                            unfocusedContainerColor = BgDark
                        ),
                        shape = RoundedCornerShape(10.dp)
                    )

                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = { runScan(urlInput) },
                        enabled = !checkingUrl && urlInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        if (checkingUrl) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = BgDark)
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Проверяем HTML и бренд...", fontWeight = FontWeight.Bold, color = BgDark)
                        } else {
                            Icon(Icons.Outlined.Search, contentDescription = null, tint = BgDark, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Проверить с ИИ", fontWeight = FontWeight.Bold, color = BgDark)
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "Быстрая проверка (безопасные):",
                        color = TextMuted,
                        fontSize = 11.sp
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = { urlInput = "https://kaspi.kz"; runScan("https://kaspi.kz") },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SafeGreen.copy(alpha = 0.35f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("kaspi.kz", color = SafeGreen, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { urlInput = "https://bankffin.kz"; runScan("https://bankffin.kz") },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SafeGreen.copy(alpha = 0.35f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("bankffin.kz", color = SafeGreen, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { urlInput = "https://academy-gp.kz"; runScan("https://academy-gp.kz") },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SafeGreen.copy(alpha = 0.35f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("academy-gp", color = SafeGreen, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Быстрая проверка (фишинг / опасные):",
                        color = TextMuted,
                        fontSize = 11.sp
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = {
                                urlInput = "https://halykbank-kz.netlify.app"
                                runScan("https://halykbank-kz.netlify.app")
                            },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.38f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Фейк Halyk", color = DangerRed, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                urlInput = "https://bankffin-kz.netlify.app"
                                runScan("https://bankffin-kz.netlify.app")
                            },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.38f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Фейк Freedom", color = DangerRed, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                urlInput = "https://e.kizdar-tokalki.net"
                                runScan("https://e.kizdar-tokalki.net")
                            },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.38f)),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("kizdar-tokalki", color = DangerRed, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }

                    checkError?.let {
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = WarnAmber, modifier = Modifier.size(15.dp))
                            Text(text = it, color = WarnAmber, fontSize = 12.5.sp)
                        }
                    }
                }
            }

            // Prominent 1-Tap QR Scanner Card
            GlassCard(cornerRadius = 14.dp) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Outlined.QrCodeScanner, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(20.dp))
                        Spacer(modifier = Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Безопасный QR-сканер",
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp
                            )
                            Text(
                                text = "Проверяет скрытую ссылку из QR-кода до перехода в браузер",
                                color = TextMuted,
                                fontSize = 12.sp
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = { openQrCamera() },
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, FocusBorder)
                    ) {
                        Icon(Icons.Outlined.QrCodeScanner, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Сканировать QR-код камерой", color = CyanAccent, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                    }
                }
            }

            AnimatedVisibility(
                visible = checkResult != null,
                enter = fadeIn() + expandVertically()
            ) {
                checkResult?.let { res ->
                    ScannerVerdictCard(
                        result = res,
                        reported = reportedCurrent,
                        onAddBlacklist = {
                            scope.launch {
                                repository.addDomainToList(res.domain, "blacklist")
                                Toast.makeText(context, "${res.domain} добавлен в ЧС", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onAddWhitelist = {
                            scope.launch {
                                repository.addDomainToList(res.domain, "whitelist")
                                Toast.makeText(context, "${res.domain} добавлен в Белый список", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onReport = {
                            if (!reportedCurrent) {
                                scope.launch {
                                    repository.reportThreat(res.sanitizedUrl, "url", res.shortSummary)
                                    reportedCurrent = true
                                    Toast.makeText(context, "Жалоба отправлена в Qalqan SOC", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    )
                }
            }
        } else {
            // Option 3: Dedicated SMS / Fake 1414 Social-Engineering Analyzer (also receives Android Share Sheet!)
            GlassCard(cornerRadius = 14.dp) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Outlined.Sms, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(19.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "Проверка СМС и соц. инженерии",
                                    color = TextPrimary,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 15.sp
                                )
                                Text(
                                    text = "Фейк 1414, звонки от «банка», кража SMS-кодов",
                                    color = TextMuted,
                                    fontSize = 11.5.sp
                                )
                            }
                        }
                        StatusPillBadge("KZ • 1414", CyanAccent)
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = smsSenderInput,
                        onValueChange = { smsSenderInput = it },
                        placeholder = { Text("Отправитель (например: +7707... или 1414-KZ)", color = TextMuted, fontSize = 12.5.sp) },
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = FocusBorder,
                            unfocusedBorderColor = CardBorder,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                            focusedContainerColor = BgDark,
                            unfocusedContainerColor = BgDark
                        ),
                        shape = RoundedCornerShape(10.dp)
                    )

                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = smsTextInput,
                        onValueChange = { smsTextInput = it },
                        placeholder = { Text("Вставьте текст СМС или поделитесь им через «Поделиться → Qalqan AI»...", color = TextMuted, fontSize = 12.5.sp) },
                        minLines = 3,
                        maxLines = 6,
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = FocusBorder,
                            unfocusedBorderColor = CardBorder,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                            focusedContainerColor = BgDark,
                            unfocusedContainerColor = BgDark
                        ),
                        shape = RoundedCornerShape(10.dp)
                    )

                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = { runSmsScan(smsSenderInput, smsTextInput) },
                        enabled = !checkingSms && smsTextInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        if (checkingSms) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = BgDark)
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Локальный ИИ анализирует СМС...", fontWeight = FontWeight.Bold, color = BgDark)
                        } else {
                            Icon(Icons.Outlined.Search, contentDescription = null, tint = BgDark, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Проверить СМС на обман", fontWeight = FontWeight.Bold, color = BgDark)
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                smsSenderInput = "+77078411414"
                                smsTextInput = "1414 eGov: Сіздің атыңызға 1 850 000 теңге несие өтінімі берілді! Өтінімді болдырмау үшін SMS-кодты 749210 қауіпсіздік қызметіне айтыңыз."
                                runSmsScan(smsSenderInput, smsTextInput, source = "demo_1414_kk")
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.42f))
                        ) {
                            Text("1414 (ҚАЗ)", color = DangerRed, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                smsSenderInput = "WhatsApp (+77053128890)"
                                smsTextInput = "Сәлеметсіз бе! Мына суреттегі сіз бе? Тез қарап көріңізші: https://kz-photo-view.xyz/photo_kz.apk"
                                runSmsScan(smsSenderInput, smsTextInput, source = "whatsapp")
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, WarnAmber.copy(alpha = 0.5f))
                        ) {
                            Text("WhatsApp .apk", color = WarnAmber, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = {
                            smsSenderInput = "+77079141400"
                            smsTextInput = "1414 eGov: На ваше имя подана заявка на кредит 2 500 000 тг. Для отмены срочно продиктуйте SMS-код специалисту службы безопасности по номеру +77079141400."
                            runSmsScan(smsSenderInput, smsTextInput, source = "demo_1414")
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.38f))
                    ) {
                        Icon(Icons.Outlined.GppBad, contentDescription = null, tint = DangerRed, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Тест: Фейк 1414 (РУС • соц. инженерия)", color = DangerRed, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }

                    smsError?.let {
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = WarnAmber, modifier = Modifier.size(15.dp))
                            Text(text = it, color = WarnAmber, fontSize = 12.5.sp)
                        }
                    }
                }
            }

            AnimatedVisibility(
                visible = smsResult != null,
                enter = fadeIn() + expandVertically()
            ) {
                smsResult?.let { res ->
                    val accent = verdictAccentColor(res.verdict)
                    val badgeLabel = when (res.verdict) {
                        "scam" -> if (res.category == "fake_1414") "DANGER • ФЕЙК 1414" else "DANGER • СОЦ. ИНЖЕНЕРИЯ"
                        "suspicious" -> "SUSPICIOUS • ПОДОЗРИТЕЛЬНО"
                        else -> "SAFE • БЕЗОПАСНО"
                    }
                    UnifiedVerdictCard(
                        actionOrVerdict = res.verdict,
                        badgeLabel = badgeLabel,
                        riskPercent = res.riskPercent,
                        targetTitle = smsSenderInput.ifBlank { "Анализ СМС / сообщения" },
                        explanation = res.explanation,
                        signals = res.reasons,
                        technicalProof = listOf(
                            "Категория" to res.category,
                            "Движок" to "Локальный ИИ",
                            "Семейный щит" to if (res.familyAlertSent) "Тревога отправлена" else "Не отправлялась"
                        ),
                        extractedLinks = res.extractedLinks,
                        footerContent = if (res.isScam) {
                            {
                                OutlinedButton(
                                    onClick = {
                                        if (!reportedSms) {
                                            scope.launch {
                                                repository.reportThreat("SMS:${smsSenderInput}", "sms", res.explanation)
                                                reportedSms = true
                                                Toast.makeText(context, "Жалоба отправлена в Qalqan SOC", Toast.LENGTH_SHORT).show()
                                            }
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, accent.copy(alpha = 0.5f))
                                ) {
                                    Icon(Icons.Outlined.Flag, contentDescription = null, tint = accent, modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (reportedSms) "Отправлено в SOC" else "Пожаловаться в Qalqan SOC", color = TextPrimary, fontSize = 12.sp)
                                }
                            }
                        } else null
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
    }

    if (showQrScanner) {
        QrScannerDialog(
            onScanned = { rawQr ->
                showQrScanner = false
                scannerMode = 0
                urlInput = rawQr
                runScan(rawQr)
            },
            onDismiss = { showQrScanner = false }
        )
    }
}

@Composable
private fun ScannerVerdictCard(
    result: MobileCheckUrlResponse,
    reported: Boolean,
    onAddBlacklist: () -> Unit,
    onAddWhitelist: () -> Unit,
    onReport: () -> Unit
) {
    val accent = verdictAccentColor(result.action)
    val badgeLabel = when (result.action) {
        "block" -> "DANGER • ФИШИНГ"
        "warn" -> "SUSPICIOUS • ПОДОЗРИТЕЛЬНО"
        else -> "SAFE • БЕЗОПАСНО"
    }
    val proof = listOf(
        "Домен" to result.domain,
        "Протокол" to if (result.sanitizedUrl.startsWith("https://")) "HTTPS (TLS)" else "HTTP",
        "Движок" to if (result.cached) "Кеш SQLite" else "Локальный ИИ",
        "Действие" to result.action.uppercase()
    )

    UnifiedVerdictCard(
        actionOrVerdict = result.action,
        badgeLabel = badgeLabel,
        riskPercent = result.riskPercent,
        targetTitle = result.domain,
        explanation = result.shortSummary,
        signals = result.reasons,
        technicalProof = proof,
        formsDetected = result.formsDetected,
        footerContent = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                if (!result.safe) {
                    OutlinedButton(
                        onClick = onReport,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, accent.copy(alpha = 0.5f))
                    ) {
                        Icon(Icons.Outlined.Flag, contentDescription = null, tint = accent, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(if (reported) "Отправлено в SOC" else "Жалоба SOC", color = TextPrimary, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onAddBlacklist,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.42f))
                    ) {
                        Icon(Icons.Outlined.Block, contentDescription = null, tint = DangerRed, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("В ЧС", color = DangerRed, fontSize = 12.sp)
                    }
                } else {
                    OutlinedButton(
                        onClick = onAddWhitelist,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, SafeGreen.copy(alpha = 0.42f))
                    ) {
                        Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = SafeGreen, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Добавить в Белый список", color = SafeGreen, fontSize = 12.sp)
                    }
                }
            }
        }
    )
}
