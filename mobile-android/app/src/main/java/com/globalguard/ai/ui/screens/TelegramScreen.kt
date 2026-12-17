package com.globalguard.ai.ui.screens

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Image
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.globalguard.ai.GlobalGuardApp
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.TdlibAuthStatus
import com.globalguard.ai.data.TdlibConfigStore
import com.globalguard.ai.data.TdlibLocalConfig
import com.globalguard.ai.data.TelegramCheckResponse
import com.globalguard.ai.data.TelegramHistoryItem
import com.globalguard.ai.ui.components.GlassCard
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.components.UnifiedVerdictCard
import com.globalguard.ai.ui.components.verdictAccentColor
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.FocusBorder
import com.globalguard.ai.ui.theme.HeroCardBrush
import com.globalguard.ai.ui.theme.IndigoAccent
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.SurfaceDark
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.TextSecondary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.launch

@Composable
fun TelegramScreen(repository: GlobalGuardRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tdlibManager = remember { (context.applicationContext as GlobalGuardApp).tdlibSessionManager }
    val tdlibState by tdlibManager.state.collectAsState()

    var mode by remember { mutableIntStateOf(0) }
    var channelInput by remember { mutableStateOf("") }
    var messageInput by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var loadingLabel by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<TelegramCheckResponse?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var reported by remember { mutableStateOf(false) }
    var recentChecks by remember { mutableStateOf<List<TelegramHistoryItem>>(emptyList()) }

    val tdlibStore = remember { TdlibConfigStore(context) }
    var tdlibConfig by remember { mutableStateOf(tdlibStore.load()) }
    var apiIdInput by remember { mutableStateOf(tdlibConfig.apiId) }
    var apiHashInput by remember { mutableStateOf(tdlibConfig.apiHash) }
    var phoneInput by remember { mutableStateOf(tdlibConfig.phoneNumber) }
    var authCodeInput by remember { mutableStateOf("") }
    var passwordInput by remember { mutableStateOf("") }

    fun reloadHistory() {
        scope.launch { recentChecks = repository.getTelegramHistory() }
    }

    LaunchedEffect(Unit) { reloadHistory() }

    val exportFilePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            loading = true
            loadingLabel = "Глубокий анализ экспорта приватного канала (до 20 постов)..."
            errorMsg = null
            reported = false
            scope.launch {
                val (title, messages) = TdlibConfigStore.parseExportedTelegramFile(context, uri)
                if (messages.isEmpty()) {
                    loading = false
                    errorMsg = "В выбранном файле не найдено сообщений Telegram (.json / .txt / .html)"
                } else {
                    val res = repository.analyzeTelegramMessages(messages, "$title (TDLib/Экспорт)")
                    loading = false
                    res.onSuccess {
                        result = it
                        reloadHistory()
                    }.onFailure {
                        errorMsg = it.message ?: "Ошибка глубокого анализа"
                    }
                }
            }
        }
    }

    val imagePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            loading = true
            loadingLabel = "Локальный ИИ анализирует скриншот..."
            errorMsg = null
            reported = false
            scope.launch {
                val res = repository.analyzeTelegramScreenshot(uri)
                loading = false
                res.onSuccess {
                    result = it
                    reloadHistory()
                }.onFailure {
                    errorMsg = it.message ?: "Ошибка анализа скриншота"
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Header Banner
        GlassCard(
            brush = HeroCardBrush,
            borderColor = CardBorder,
            cornerRadius = 14.dp
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Telegram Анти-Скам ИИ",
                        color = TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.5.sp
                    )
                    StatusPillBadge(
                        text = if (tdlibState.status == TdlibAuthStatus.READY) "TDLib Live" else "Public + Private",
                        color = if (tdlibState.status == TdlibAuthStatus.READY) SafeGreen else CyanAccent
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Выявляет крипто-скам, раскрутку депозитов, фейковые выплаты банков, вредоносные APK и поддельных ботов. Поддерживает нативную локальную сессию TDLib.",
                    color = TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
            }
        }

        // 3-Mode Pill Switcher
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("Канал / t.me/+", "Скриншот ИИ", "Чат и Бот").forEachIndexed { idx, label ->
                FilterChip(
                    selected = mode == idx,
                    onClick = { mode = idx },
                    label = { Text(label, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = CyanAccent.copy(alpha = 0.14f),
                        selectedLabelColor = CyanAccent,
                        labelColor = TextMuted
                    ),
                    border = FilterChipDefaults.filterChipBorder(
                        enabled = true,
                        selected = mode == idx,
                        borderColor = CardBorder,
                        selectedBorderColor = FocusBorder
                    )
                )
            }
        }

        // Active Mode Input Card
        when (mode) {
            0 -> {
                GlassCard(cornerRadius = 14.dp) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Public, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Публичный канал или приватный инвайт", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = if (tdlibState.status == TdlibAuthStatus.READY) {
                                "TDLib активен: приватные ссылки t.me/+ проверяются напрямую через вашу локальную сессию!"
                            } else {
                                "Поддерживает @username, t.me/channel и закрытые приглашения t.me/+..."
                            },
                            color = if (tdlibState.status == TdlibAuthStatus.READY) SafeGreen else TextMuted,
                            fontSize = 12.sp
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedTextField(
                            value = channelInput,
                            onValueChange = { channelInput = it },
                            placeholder = { Text("@channel или https://t.me/+...", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 13.sp) },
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
                        Spacer(modifier = Modifier.height(10.dp))
                        Button(
                            onClick = {
                                val t = channelInput.trim()
                                if (t.isEmpty()) return@Button
                                loading = true
                                errorMsg = null
                                reported = false
                                val isPrivateInvite = t.contains("t.me/+") || t.contains("joinchat/")
                                loadingLabel = if (isPrivateInvite && tdlibState.status == TdlibAuthStatus.READY) {
                                    "TDLib Live извлекает данные приватного канала..."
                                } else {
                                    "Анализируем посты, ссылки и репутацию..."
                                }
                                scope.launch {
                                    if (isPrivateInvite && tdlibState.status == TdlibAuthStatus.READY) {
                                        val tdRes = tdlibManager.inspectInviteLink(t)
                                        if (tdRes.isSuccess) {
                                            val (title, msgs) = tdRes.getOrThrow()
                                            loadingLabel = "Локальный ИИ анализирует сообщения ($title)..."
                                            val aiRes = repository.analyzeTelegramMessages(msgs, title)
                                            loading = false
                                            aiRes.onSuccess {
                                                result = it
                                                reloadHistory()
                                            }.onFailure {
                                                errorMsg = it.message ?: "Ошибка ИИ-анализа"
                                            }
                                            return@launch
                                        }
                                    }
                                    val res = repository.analyzeTelegramChannel(t)
                                    loading = false
                                    res.onSuccess {
                                        result = it
                                        reloadHistory()
                                    }.onFailure {
                                        errorMsg = it.message ?: "Ошибка проверки канала"
                                    }
                                }
                            },
                            enabled = !loading && channelInput.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("Проверить канал с ИИ", fontWeight = FontWeight.Bold, color = BgDark)
                        }
                    }
                }
            }

            1 -> {
                GlassCard(cornerRadius = 14.dp) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Image, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(19.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Проверка скриншота (Локальный ИИ)", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Работает даже для приватных каналов с запретом пересылки. ИИ распознает текст, ссылки, логотипы банков и обещания заработка прямо с картинки.",
                            color = TextMuted,
                            fontSize = 12.sp,
                            lineHeight = 17.5.sp
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        Button(
                            onClick = { imagePicker.launch("image/*") },
                            enabled = !loading,
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Outlined.Image, contentDescription = null, modifier = Modifier.size(18.dp), tint = BgDark)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Выбрать скриншот из галереи", fontWeight = FontWeight.Bold, color = BgDark)
                        }
                    }
                }
            }

            else -> {
                GlassCard(cornerRadius = 14.dp) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Lock, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Приватный чат: пересылка или текст", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        Button(
                            onClick = {
                                val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/cybersecurity_1bot"))
                                runCatching { context.startActivity(intent) }
                                    .onFailure {
                                        Toast.makeText(context, "Откройте @cybersecurity_1bot в Telegram", Toast.LENGTH_SHORT).show()
                                    }
                            },
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = null, tint = BgDark, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Переслать пост в @cybersecurity_1bot", fontWeight = FontWeight.Bold, color = BgDark)
                        }

                        Spacer(modifier = Modifier.height(14.dp))
                        Text("Или вставьте текст подозрительного сообщения:", color = TextMuted, fontSize = 12.sp)
                        Spacer(modifier = Modifier.height(6.dp))
                        OutlinedTextField(
                            value = messageInput,
                            onValueChange = { messageInput = it },
                            placeholder = { Text("Например: «Раскрутка депозита x10, переведите на карту...»", color = TextMuted, fontSize = 13.sp) },
                            minLines = 3,
                            maxLines = 5,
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
                        OutlinedButton(
                            onClick = {
                                val txt = messageInput.trim()
                                if (txt.isEmpty()) return@OutlinedButton
                                loading = true
                                loadingLabel = "ИИ проверяет сообщение на обман..."
                                errorMsg = null
                                reported = false
                                scope.launch {
                                    val res = repository.analyzeTelegramMessages(listOf(txt), "Приватный чат")
                                    loading = false
                                    res.onSuccess {
                                        result = it
                                        reloadHistory()
                                    }.onFailure {
                                        errorMsg = it.message ?: "Ошибка проверки сообщения"
                                    }
                                }
                            },
                            enabled = !loading && messageInput.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, FocusBorder)
                        ) {
                            Icon(Icons.AutoMirrored.Outlined.Chat, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Проверить текст с ИИ", color = TextPrimary, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        if (loading) {
            GlassCard(borderColor = FocusBorder, cornerRadius = 14.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = CyanAccent)
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(loadingLabel, color = TextPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
                }
            }
        }

        errorMsg?.let {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = WarnAmber, modifier = Modifier.size(15.dp))
                Text(it, color = WarnAmber, fontSize = 12.5.sp)
            }
        }

        AnimatedVisibility(
            visible = result != null,
            enter = fadeIn() + expandVertically()
        ) {
            result?.let { r ->
                TelegramVerdictCardPro(
                    res = r,
                    reported = reported,
                    onReport = {
                        if (!reported) {
                            scope.launch {
                                repository.reportThreat(r.target, "telegram", r.explanation)
                                reported = true
                                Toast.makeText(context, "Жалоба на Telegram отправлена в SOC", Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                )
            }
        }

        // REAL NATIVE TDLib LIVE SESSION MODE
        val tdStatusLabel = when (tdlibState.status) {
            TdlibAuthStatus.READY -> "Live • Подключено"
            TdlibAuthStatus.WAIT_CODE -> "Введите код"
            TdlibAuthStatus.WAIT_PASSWORD -> "Нужен 2FA пароль"
            TdlibAuthStatus.WAIT_PHONE -> "Введите номер"
            TdlibAuthStatus.CONNECTING -> "Подключение..."
            TdlibAuthStatus.ERROR -> "Ошибка"
            TdlibAuthStatus.DISCONNECTED -> "Отключено"
        }
        val tdStatusColor = when (tdlibState.status) {
            TdlibAuthStatus.READY -> SafeGreen
            TdlibAuthStatus.WAIT_CODE, TdlibAuthStatus.WAIT_PASSWORD, TdlibAuthStatus.WAIT_PHONE -> WarnAmber
            TdlibAuthStatus.ERROR -> DangerRed
            else -> CyanAccent
        }

        GlassCard(
            borderColor = if (tdlibState.status == TdlibAuthStatus.READY) SafeGreen.copy(alpha = 0.45f)
            else if (tdlibConfig.enabled) FocusBorder else CardBorder,
            cornerRadius = 14.dp
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Outlined.Tune, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(19.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Column {
                            Text(
                                text = "Расширенный режим (TDLib)",
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.5.sp
                            )
                            Text(
                                text = "Нативный MTProto • Приватные каналы",
                                color = CyanAccent,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                    }
                    Switch(
                        checked = tdlibConfig.enabled,
                        onCheckedChange = { enabled ->
                            tdlibConfig = tdlibConfig.copy(enabled = enabled)
                            tdlibStore.save(tdlibConfig)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = BgDark,
                            checkedTrackColor = CyanAccent
                        )
                    )
                }

                Text(
                    text = "Архитектура Privacy-by-Design: нативный движок TDLib (libtdjni.so) подключается к Telegram напрямую с вашего телефона. Ключи сессии никогда не покидают устройство — на ИИ-проверку уходят только тексты и ссылки выбранного вами канала.",
                    color = TextMuted,
                    fontSize = 11.5.sp,
                    lineHeight = 17.sp
                )

                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(TdlibConfigStore.OPEN_SOURCE_CLIENT_URL))
                        runCatching { context.startActivity(intent) }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, CardBorder)
                ) {
                    Icon(Icons.Outlined.Code, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Открытый исходный код клиента (GitHub)", color = TextSecondary, fontSize = 12.sp)
                }

                AnimatedVisibility(visible = tdlibConfig.enabled) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        HorizontalDivider(color = CardBorder, thickness = 1.dp)

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (tdlibState.accountLabel.isNotBlank() && tdlibState.status == TdlibAuthStatus.READY) {
                                    tdlibState.accountLabel
                                } else {
                                    "Сессия TDLib (MTProto)"
                                },
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                modifier = Modifier.weight(1f)
                            )
                            StatusPillBadge(text = tdStatusLabel, color = tdStatusColor)
                        }

                        tdlibState.errorMessage?.let { err ->
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = DangerRed, modifier = Modifier.size(14.dp))
                                Text(err, color = DangerRed, fontSize = 11.5.sp)
                            }
                        }

                        if (tdlibState.status != TdlibAuthStatus.READY) {
                            OutlinedTextField(
                                value = apiIdInput,
                                onValueChange = { apiIdInput = it },
                                label = { Text("Telegram API ID (my.telegram.org)", fontSize = 11.sp) },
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
                            OutlinedTextField(
                                value = apiHashInput,
                                onValueChange = { apiHashInput = it },
                                label = { Text("Telegram API Hash (хранится локально)", fontSize = 11.sp) },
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
                            OutlinedTextField(
                                value = phoneInput,
                                onValueChange = { phoneInput = it },
                                label = { Text("Номер телефона Telegram (+7...)", fontSize = 11.sp) },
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

                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(
                                    onClick = {
                                        tdlibConfig = TdlibLocalConfig(
                                            enabled = true,
                                            apiId = apiIdInput,
                                            apiHash = apiHashInput,
                                            phoneNumber = phoneInput
                                        )
                                        tdlibStore.save(tdlibConfig)
                                        if (tdlibState.status == TdlibAuthStatus.WAIT_PHONE) {
                                            tdlibManager.submitPhone(phoneInput)
                                        } else {
                                            tdlibManager.connect(tdlibConfig)
                                        }
                                    },
                                    enabled = tdlibState.status != TdlibAuthStatus.CONNECTING,
                                    modifier = Modifier.weight(1f).height(44.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    if (tdlibState.status == TdlibAuthStatus.CONNECTING) {
                                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = BgDark)
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text("Подключение...", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                    } else {
                                        Text("Подключить TDLib", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                    }
                                }
                                OutlinedButton(
                                    onClick = {
                                        tdlibManager.logout()
                                        tdlibStore.clear()
                                        tdlibConfig = TdlibLocalConfig(enabled = true)
                                        apiIdInput = ""
                                        apiHashInput = ""
                                        phoneInput = ""
                                        authCodeInput = ""
                                        passwordInput = ""
                                        Toast.makeText(context, "Локальные ключи удалены", Toast.LENGTH_SHORT).show()
                                    },
                                    modifier = Modifier.height(44.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, CardBorder)
                                ) {
                                    Text("Сброс", color = TextMuted, fontSize = 12.sp)
                                }
                            }

                            // Step 2a: Verification Code Input
                            if (tdlibState.status == TdlibAuthStatus.WAIT_CODE) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(BgDark)
                                        .border(1.dp, WarnAmber.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        "Введите код подтверждения из приложения Telegram",
                                        color = WarnAmber,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    OutlinedTextField(
                                        value = authCodeInput,
                                        onValueChange = { authCodeInput = it },
                                        placeholder = { Text("12345", color = TextMuted, fontFamily = FontFamily.Monospace) },
                                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 15.sp),
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = OutlinedTextFieldDefaults.colors(
                                            focusedBorderColor = FocusBorder,
                                            unfocusedBorderColor = CardBorder,
                                            focusedTextColor = TextPrimary,
                                            unfocusedTextColor = TextPrimary,
                                            focusedContainerColor = SurfaceDark,
                                            unfocusedContainerColor = SurfaceDark
                                        ),
                                        shape = RoundedCornerShape(10.dp)
                                    )
                                    Button(
                                        onClick = { tdlibManager.submitAuthCode(authCodeInput) },
                                        enabled = authCodeInput.trim().length >= 4,
                                        modifier = Modifier.fillMaxWidth().height(42.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = SafeGreen),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("Подтвердить код", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                    }
                                }
                            }

                            // Step 2b: 2FA Cloud Password Input
                            if (tdlibState.status == TdlibAuthStatus.WAIT_PASSWORD) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(BgDark)
                                        .border(1.dp, WarnAmber.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = buildString {
                                            append("Введите облачный пароль 2FA")
                                            if (tdlibState.passwordHint.isNotBlank()) {
                                                append(" (подсказка: ${tdlibState.passwordHint})")
                                            }
                                        },
                                        color = WarnAmber,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    OutlinedTextField(
                                        value = passwordInput,
                                        onValueChange = { passwordInput = it },
                                        placeholder = { Text("Облачный пароль Telegram", color = TextMuted) },
                                        visualTransformation = PasswordVisualTransformation(),
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = OutlinedTextFieldDefaults.colors(
                                            focusedBorderColor = FocusBorder,
                                            unfocusedBorderColor = CardBorder,
                                            focusedTextColor = TextPrimary,
                                            unfocusedTextColor = TextPrimary,
                                            focusedContainerColor = SurfaceDark,
                                            unfocusedContainerColor = SurfaceDark
                                        ),
                                        shape = RoundedCornerShape(10.dp)
                                    )
                                    Button(
                                        onClick = { tdlibManager.submitPassword(passwordInput) },
                                        enabled = passwordInput.isNotEmpty(),
                                        modifier = Modifier.fillMaxWidth().height(42.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = SafeGreen),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("Войти с 2FA", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                    }
                                }
                            }
                        } else {
                            // Step 3: Live Session Ready -> Load & Inspect Private Channels Directly!
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(
                                    onClick = { tdlibManager.loadChats() },
                                    enabled = !tdlibState.loadingChats,
                                    modifier = Modifier.weight(1f).height(42.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    if (tdlibState.loadingChats) {
                                        CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = BgDark)
                                    } else {
                                        Icon(Icons.Outlined.Refresh, contentDescription = null, tint = BgDark, modifier = Modifier.size(16.dp))
                                    }
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Обновить каналы", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                                OutlinedButton(
                                    onClick = { tdlibManager.logout() },
                                    modifier = Modifier.height(42.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.45f))
                                ) {
                                    Icon(Icons.AutoMirrored.Outlined.Logout, contentDescription = null, tint = DangerRed, modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Выйти", color = DangerRed, fontSize = 12.sp)
                                }
                            }

                            if (tdlibState.chats.isNotEmpty()) {
                                Text(
                                    text = "Ваши каналы и чаты (нажмите «Скан» для проверки 20 постов):",
                                    color = TextMuted,
                                    fontSize = 11.5.sp
                                )
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    tdlibState.chats.take(15).forEach { chat ->
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clip(RoundedCornerShape(10.dp))
                                                .background(BgDark)
                                                .border(1.dp, CardBorder, RoundedCornerShape(10.dp))
                                                .padding(horizontal = 10.dp, vertical = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                                Text(
                                                    text = chat.title.take(30),
                                                    color = TextPrimary,
                                                    fontWeight = FontWeight.SemiBold,
                                                    fontSize = 12.5.sp
                                                )
                                                Text(
                                                    text = chat.typeLabel,
                                                    color = if (chat.isChannelOrGroup) CyanAccent else TextMuted,
                                                    fontSize = 10.5.sp,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                            OutlinedButton(
                                                onClick = {
                                                    loading = true
                                                    loadingLabel = "TDLib читает 20 постов из «${chat.title.take(22)}»..."
                                                    errorMsg = null
                                                    reported = false
                                                    scope.launch {
                                                        val msgsRes = tdlibManager.fetchRecentMessages(chat.chatId, 20)
                                                        val msgs = msgsRes.getOrNull().orEmpty()
                                                        if (msgs.isEmpty()) {
                                                            loading = false
                                                            errorMsg = msgsRes.exceptionOrNull()?.message
                                                                ?: "В этом чате не найдено текстовых сообщений для анализа"
                                                        } else {
                                                            loadingLabel = "Локальный ИИ проверяет ${msgs.size} постов..."
                                                            val aiRes = repository.analyzeTelegramMessages(msgs, "${chat.title} (TDLib Live)")
                                                            loading = false
                                                            aiRes.onSuccess {
                                                                result = it
                                                                reloadHistory()
                                                            }.onFailure {
                                                                errorMsg = it.message ?: "Ошибка анализа TDLib"
                                                            }
                                                        }
                                                    }
                                                },
                                                enabled = !loading,
                                                shape = RoundedCornerShape(8.dp),
                                                border = BorderStroke(1.dp, FocusBorder)
                                            ) {
                                                Icon(Icons.Outlined.Search, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(14.dp))
                                                Spacer(modifier = Modifier.width(4.dp))
                                                Text("Скан", color = CyanAccent, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        HorizontalDivider(color = CardBorder, thickness = 1.dp)

                        // Offline Export Scanner (Works without TDLib login too)
                        Button(
                            onClick = {
                                exportFilePicker.launch(arrayOf("application/json", "text/plain", "text/html", "*/*"))
                            },
                            enabled = !loading,
                            modifier = Modifier.fillMaxWidth().height(44.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = IndigoAccent),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Outlined.FolderOpen, contentDescription = null, tint = Color.White, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Скан экспорта чата (.json / .txt / .html)", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        if (recentChecks.isNotEmpty()) {
            Text(
                text = "Недавние проверки Telegram",
                color = TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp
            )
            recentChecks.take(8).forEach { item ->
                val accent = verdictAccentColor(item.verdict)
                GlassCard(borderColor = CardBorder, cornerRadius = 14.dp) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = item.title.take(32),
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.5.sp,
                                modifier = Modifier.weight(1f)
                            )
                            StatusPillBadge("${item.verdict.uppercase()} ${item.riskPercent}%", accent)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(item.explanation, color = TextMuted, fontSize = 12.sp, maxLines = 3, lineHeight = 17.sp)
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun TelegramVerdictCardPro(
    res: TelegramCheckResponse,
    reported: Boolean,
    onReport: () -> Unit
) {
    val accent = verdictAccentColor(res.verdict)
    val label = when (res.verdict) {
        "scam" -> "DANGER • МОШЕННИЧЕСТВО"
        "suspicious" -> "SUSPICIOUS • ПОДОЗРИТЕЛЬНО"
        else -> "SAFE • БЕЗОПАСНО"
    }
    val proof = listOf(
        "Цель" to res.target.take(40),
        "Метод" to res.checkType,
        "Движок" to "Локальный ИИ",
        "Вердикт" to res.verdict.uppercase()
    )

    UnifiedVerdictCard(
        actionOrVerdict = res.verdict,
        badgeLabel = label,
        riskPercent = res.riskPercent,
        targetTitle = res.title ?: res.target,
        explanation = res.explanation,
        signals = res.reasons,
        technicalProof = proof,
        extractedLinks = res.extractedLinks,
        footerContent = if (res.verdict != "safe") {
            {
                OutlinedButton(
                    onClick = onReport,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.55f))
                ) {
                    Icon(Icons.Outlined.Flag, contentDescription = null, tint = accent, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (reported) "Отправлено в Sentra SOC" else "Пожаловаться в Sentra SOC",
                        color = TextPrimary,
                        fontSize = 12.sp
                    )
                }
            }
        } else null
    )
}
