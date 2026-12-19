package com.globalguard.ai.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.FamilyRestroom
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.ProtectionStats
import com.globalguard.ai.data.ShieldPrefs
import com.globalguard.ai.service.ChromeUrlAccessibilityService
import com.globalguard.ai.service.PermissionHelper
import com.globalguard.ai.ui.components.GlassCard
import com.globalguard.ai.ui.components.QrScannerDialog
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CardDark
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.FocusBorder
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.SurfaceDark
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.TextSecondary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ProtectionScreen(
    repository: GlobalGuardRepository,
    isActive: Boolean = true,
    onOpenScanner: () -> Unit = {}
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    var masterShieldEnabled by remember { mutableStateOf(ShieldPrefs.isMasterShieldEnabled(context)) }
    var accessibilityEnabled by remember { mutableStateOf(false) }
    var overlayEnabled by remember { mutableStateOf(false) }
    var smsShieldEnabled by remember { mutableStateOf(false) }
    var batteryUnrestricted by remember { mutableStateOf(false) }
    var stats by remember { mutableStateOf(ProtectionStats(0, 0, 0, 0, 0, 0L)) }
    var syncingRules by remember { mutableStateOf(false) }

    var setupExpanded by remember { mutableStateOf(false) }
    var familyExpanded by remember { mutableStateOf(false) }

    // Family Shield (Guardian Mode) state
    var familyPaired by remember { mutableStateOf(ShieldPrefs.isFamilyPaired(context)) }
    var guardianName by remember { mutableStateOf(ShieldPrefs.getGuardianName(context)) }
    var protectedNameInput by remember { mutableStateOf(ShieldPrefs.getProtectedName(context)) }
    var protectedPhoneInput by remember { mutableStateOf(ShieldPrefs.getProtectedPhone(context)) }
    var manualPairCode by remember { mutableStateOf("") }
    var pairingBusy by remember { mutableStateOf(false) }
    var showFamilyQrScanner by remember { mutableStateOf(false) }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            showFamilyQrScanner = true
        } else {
            Toast.makeText(context, "Разрешите доступ к камере для сканирования QR опекуна", Toast.LENGTH_SHORT).show()
        }
    }

    fun refreshStatus() {
        scope.launch {
            val snap = withContext(Dispatchers.IO) {
                arrayOf<Any>(
                    ShieldPrefs.isMasterShieldEnabled(context),
                    PermissionHelper.isAccessibilityServiceEnabled(context),
                    PermissionHelper.isOverlayPermissionGranted(context),
                    PermissionHelper.isNotificationListenerEnabled(context),
                    PermissionHelper.isIgnoringBatteryOptimizations(context),
                    ShieldPrefs.isFamilyPaired(context),
                    ShieldPrefs.getGuardianName(context)
                )
            }
            masterShieldEnabled = snap[0] as Boolean
            accessibilityEnabled = snap[1] as Boolean
            overlayEnabled = snap[2] as Boolean
            smsShieldEnabled = snap[3] as Boolean
            batteryUnrestricted = snap[4] as Boolean
            familyPaired = snap[5] as Boolean
            guardianName = snap[6] as String
            stats = repository.getStats()
        }
    }

    fun performFamilyPair(rawQrOrCode: String) {
        if (rawQrOrCode.isBlank()) return
        pairingBusy = true
        scope.launch {
            val res = repository.pairFamilyShield(
                rawQrOrCode = rawQrOrCode,
                protectedName = protectedNameInput,
                protectedPhone = protectedPhoneInput
            )
            pairingBusy = false
            res.onSuccess {
                refreshStatus()
                manualPairCode = ""
                Toast.makeText(context, "Семейный щит активирован! Опекун: ${it.guardianName}", Toast.LENGTH_LONG).show()
            }.onFailure { err ->
                Toast.makeText(context, err.message ?: "Не удалось привязать Семейный щит", Toast.LENGTH_LONG).show()
            }
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) refreshStatus()
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(Unit) {
        refreshStatus()
        if (stats.lastRulesSyncMillis == 0L) {
            repository.syncRules()
            stats = repository.getStats()
        }
    }

    val activeModules = 1 + (if (accessibilityEnabled) 1 else 0) + (if (overlayEnabled) 1 else 0) + (if (smsShieldEnabled) 1 else 0)
    val allModulesReady = activeModules == 4
    val shieldRingColor = when {
        !masterShieldEnabled -> TextMuted
        allModulesReady -> SafeGreen
        else -> CyanAccent
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(10.dp))

        // Minimalist VPN-Style Status Header
        StatusPillBadge(
            text = when {
                !masterShieldEnabled -> "ЗАЩИТА ВЫКЛЮЧЕНА"
                allModulesReady -> "ЗАЩИТА АКТИВНА"
                else -> "АКТИВНО $activeModules ИЗ 4"
            },
            color = shieldRingColor
        )

        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text = when {
                !masterShieldEnabled -> "Нажмите для включения защиты"
                allModulesReady -> "Chrome, ссылки, СМС 1414 и ИИ-щит под охраной"
                else -> "Щит включён • Настройка модулей в меню ниже"
            },
            color = TextMuted,
            fontSize = 12.sp,
            textAlign = TextAlign.Center
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Iconic Minimalist VPN-Style Circular Power Button
        MinimalistPowerButton(
            enabled = masterShieldEnabled,
            animatePulse = isActive && masterShieldEnabled,
            ringColor = shieldRingColor,
            onToggle = {
                val next = !masterShieldEnabled
                masterShieldEnabled = next
                ShieldPrefs.setMasterShieldEnabled(context, next)
                ChromeUrlAccessibilityService.syncMasterShieldState(next)
                Toast.makeText(
                    context,
                    if (next) "Защита Qalqan AI включена" else "Защита Qalqan AI выключена",
                    Toast.LENGTH_SHORT
                ).show()
            }
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Compact Telemetry Strip
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            HeroStatTile("Угроз", stats.blockedCount.toString(), DangerRed, Modifier.weight(1f))
            HeroStatTile("Безопасно", stats.safeCount.toString(), SafeGreen, Modifier.weight(1f))
            HeroStatTile("В базе ЧС", stats.blacklistedDomainsCount.toString(), CyanAccent, Modifier.weight(1f))
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Menu Row 1: Family Shield (Guardian Mode for Parents)
        GlassCard(
            borderColor = if (familyPaired) SafeGreen.copy(alpha = 0.42f) else if (familyExpanded) FocusBorder else CardBorder,
            cornerRadius = 14.dp
        ) {
            Column {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { familyExpanded = !familyExpanded }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val fAccent = if (familyPaired) SafeGreen else CyanAccent
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(fAccent.copy(alpha = 0.12f))
                            .border(1.dp, fAccent.copy(alpha = 0.32f), RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.FamilyRestroom,
                            contentDescription = null,
                            tint = fAccent,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Семейный щит (Guardian Mode)",
                            color = TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = if (familyPaired) {
                                "Опекун: ${guardianName.ifBlank { "Telegram" }} • Тревоги в 1 сек"
                            } else {
                                "Защита родителей: привязка в 1 QR-код"
                            },
                            color = if (familyPaired) SafeGreen else TextMuted,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    StatusPillBadge(
                        text = if (familyPaired) "Активен" else "1 QR",
                        color = if (familyPaired) SafeGreen else CyanAccent
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Icon(
                        imageVector = if (familyExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                        tint = TextMuted,
                        modifier = Modifier.size(20.dp)
                    )
                }

                AnimatedVisibility(
                    visible = familyExpanded,
                    enter = fadeIn() + expandVertically(),
                    exit = fadeOut() + shrinkVertically()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        HorizontalDivider(color = CardBorder, thickness = 1.dp)

                        Text(
                            text = "При риске ≥ 80% (скам-сайт, фейк-СМС 1414 или установка неизвестного .APK) телефон блокируется мгновенно, а детям в @cybersecurity_1bot прилетает тревога с кнопками «Разрешить» / «Заблокировать навсегда».",
                            color = TextMuted,
                            fontSize = 11.5.sp,
                            lineHeight = 16.5.sp
                        )

                        if (!familyPaired) {
                            OutlinedTextField(
                                value = protectedNameInput,
                                onValueChange = { protectedNameInput = it },
                                label = { Text("Чей это телефон (например: Мама / Бабушка)", fontSize = 11.sp) },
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
                                value = protectedPhoneInput,
                                onValueChange = { protectedPhoneInput = it },
                                label = { Text("Телефон родителя для быстрого звонка (+7...)", fontSize = 11.sp) },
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

                            Button(
                                onClick = {
                                    val granted = ContextCompat.checkSelfPermission(
                                        context,
                                        Manifest.permission.CAMERA
                                    ) == PackageManager.PERMISSION_GRANTED
                                    if (granted) {
                                        showFamilyQrScanner = true
                                    } else {
                                        cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                                    }
                                },
                                enabled = !pairingBusy,
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = CyanAccent),
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                if (pairingBusy) {
                                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = BgDark)
                                } else {
                                    Icon(Icons.Outlined.QrCodeScanner, contentDescription = null, tint = BgDark, modifier = Modifier.size(18.dp))
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Привязать по QR-коду из Telegram", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = manualPairCode,
                                    onValueChange = { manualPairCode = it.uppercase() },
                                    placeholder = { Text("Или код из /family (ABC123)", color = TextMuted, fontSize = 11.5.sp) },
                                    textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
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
                                OutlinedButton(
                                    onClick = { performFamilyPair(manualPairCode) },
                                    enabled = !pairingBusy && manualPairCode.trim().length >= 4,
                                    modifier = Modifier.height(52.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, FocusBorder)
                                ) {
                                    Text("ОК", color = CyanAccent, fontWeight = FontWeight.Bold)
                                }
                            }

                            OutlinedButton(
                                onClick = {
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/cybersecurity_1bot"))
                                    runCatching { context.startActivity(intent) }
                                },
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, CardBorder)
                            ) {
                                Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(15.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Получить QR: /family в @cybersecurity_1bot", color = TextSecondary, fontSize = 12.sp)
                            }
                        } else {
                            // Paired State
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(BgDark)
                                    .border(1.dp, SafeGreen.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "Опекун в Telegram: ${guardianName.ifBlank { "Подключён" }}",
                                    color = SafeGreen,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.sp
                                )
                                Text(
                                    text = "Защищаемое устройство: ${ShieldPrefs.getProtectedName(context)}",
                                    color = TextSecondary,
                                    fontSize = 12.sp
                                )
                            }

                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(
                                    onClick = {
                                        scope.launch {
                                            val r = repository.sendFamilyAlert(
                                                threatType = "test",
                                                target = "https://halykbank-kz.netlify.app",
                                                riskPercent = 96,
                                                summary = "Тестовая проверка Семейного щита: мгновенная тревога на телефон опекуна работает!"
                                            )
                                            Toast.makeText(
                                                context,
                                                if (r.getOrNull()?.success == true) "Тест-тревога отправлена в Telegram!" else "Ошибка отправки тревоги",
                                                Toast.LENGTH_SHORT
                                            ).show()
                                        }
                                    },
                                    modifier = Modifier.weight(1f).height(44.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = SafeGreen),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    Icon(Icons.Outlined.NotificationsActive, contentDescription = null, tint = BgDark, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Тест тревоги", color = BgDark, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                }
                                OutlinedButton(
                                    onClick = {
                                        ShieldPrefs.clearFamilyPairing(context)
                                        refreshStatus()
                                        Toast.makeText(context, "Семейный щит отключён", Toast.LENGTH_SHORT).show()
                                    },
                                    modifier = Modifier.height(44.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.42f))
                                ) {
                                    Text("Отвязать", color = DangerRed, fontSize = 12.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // Menu Row 2: Collapsible "Настроить защиту"
        GlassCard(
            borderColor = if (setupExpanded) FocusBorder else CardBorder,
            cornerRadius = 14.dp
        ) {
            Column {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { setupExpanded = !setupExpanded }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(CyanAccent.copy(alpha = 0.12f))
                            .border(1.dp, CyanAccent.copy(alpha = 0.3f), RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Tune,
                            contentDescription = null,
                            tint = CyanAccent,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Настроить защиту",
                            color = TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = "Gatekeeper, Chrome, СМС 1414, батарея, DNS",
                            color = TextMuted,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPillBadge(
                        text = "$activeModules/4",
                        color = if (allModulesReady && batteryUnrestricted) SafeGreen else WarnAmber
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Icon(
                        imageVector = if (setupExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                        tint = TextMuted,
                        modifier = Modifier.size(20.dp)
                    )
                }

                AnimatedVisibility(
                    visible = setupExpanded,
                    enter = fadeIn() + expandVertically(),
                    exit = fadeOut() + shrinkVertically()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        HorizontalDivider(color = CardBorder, thickness = 1.dp)

                        // Sync Threat DB Row
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgDark)
                                .border(1.dp, CardBorder, RoundedCornerShape(10.dp))
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("База угроз Qalqan AI", color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text("Офлайн-правила: ${stats.blacklistedDomainsCount} доменов", color = TextMuted, fontSize = 11.sp)
                            }
                            IconButton(
                                onClick = {
                                    if (!syncingRules) {
                                        syncingRules = true
                                        scope.launch {
                                            val r = repository.syncRules()
                                            syncingRules = false
                                            refreshStatus()
                                            Toast.makeText(
                                                context,
                                                if (r.isSuccess) "База угроз синхронизирована" else "Не удалось обновить базу",
                                                Toast.LENGTH_SHORT
                                            ).show()
                                        }
                                    }
                                }
                            ) {
                                if (syncingRules) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = CyanAccent)
                                } else {
                                    Icon(Icons.Outlined.Refresh, contentDescription = "Обновить базу", tint = CyanAccent)
                                }
                            }
                        }

                        SetupModuleCard(
                            step = "01",
                            icon = Icons.Outlined.Link,
                            title = "Перехват ссылок (Gatekeeper)",
                            subtitle = "Проверяет ссылки из WhatsApp, Telegram, SMS и почты до запуска браузера.",
                            active = true,
                            statusLabel = "Активно",
                            actionLabel = "Приложения по умолчанию",
                            onAction = { PermissionHelper.openDefaultAppsSettings(context) }
                        )

                        SetupModuleCard(
                            step = "02",
                            icon = Icons.Outlined.Public,
                            title = "Защита адресной строки Chrome",
                            subtitle = "Читает только URL в адресной строке (никогда пароли/чаты). На Android 13+/Xiaomi сначала разрешите «Ограниченные настройки» в «О приложении».",
                            active = accessibilityEnabled,
                            statusLabel = if (accessibilityEnabled) "Включено" else "Выключено",
                            actionLabel = if (accessibilityEnabled) "Открыть настройки" else "Включить защиту Chrome",
                            onAction = { PermissionHelper.openAccessibilitySettings(context) },
                            secondaryActionLabel = if (accessibilityEnabled) null else "Снять «Restricted setting» (О приложении)",
                            onSecondaryAction = if (accessibilityEnabled) null else {
                                { PermissionHelper.openAppInfoSettings(context) }
                            }
                        )

                        SetupModuleCard(
                            step = "02+",
                            icon = Icons.Outlined.Layers,
                            title = "Плашка и экран блокировки",
                            subtitle = "Показывает зелёную плашку (3.5 сек) на безопасных сайтах и красный экран на фишинге.",
                            active = overlayEnabled,
                            statusLabel = if (overlayEnabled) "Разрешено" else "Нужен доступ",
                            actionLabel = if (overlayEnabled) "Проверить доступ" else "Разрешить поверх окон",
                            onAction = { PermissionHelper.openOverlaySettings(context) }
                        )

                        SetupModuleCard(
                            step = "03",
                            icon = Icons.Outlined.Sms,
                            title = "Защита СМС, WhatsApp и 1414",
                            subtitle = "Ловит фейк-1414, соц. инженерию банков и попытки установить неизвестный .APK через уведомления (без доступа к перепискам — фильтр работает локально).",
                            active = smsShieldEnabled,
                            statusLabel = if (smsShieldEnabled) "Включено" else "Выключено",
                            actionLabel = if (smsShieldEnabled) "Настройки уведомлений" else "Включить защиту СМС / 1414",
                            onAction = { PermissionHelper.openNotificationListenerSettings(context) }
                        )

                        SetupModuleCard(
                            step = "BG",
                            icon = Icons.Outlined.BatteryChargingFull,
                            title = "Батарея и Автозапуск (Xiaomi)",
                            subtitle = "Отключите ограничения батареи и включите Автозапуск, чтобы MIUI не останавливал защиту в фоне.",
                            active = batteryUnrestricted,
                            statusLabel = if (batteryUnrestricted) "Без ограничений" else "Ограничено",
                            actionLabel = if (batteryUnrestricted) "Настройки батареи (включено)" else "Не ограничивать батарею (1 клик)",
                            onAction = { PermissionHelper.requestIgnoreBatteryOptimizations(context) },
                            secondaryActionLabel = "Открыть Автозапуск Xiaomi (Autostart)",
                            onSecondaryAction = { PermissionHelper.openXiaomiAutostartSettings(context) }
                        )

                        // Private DNS sub-card
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgDark)
                                .border(1.dp, CardBorder, RoundedCornerShape(10.dp))
                                .padding(12.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                                StepBadge("DNS", CyanAccent)
                                Spacer(modifier = Modifier.width(8.dp))
                                Icon(Icons.Outlined.Dns, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(17.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Системный Private DNS", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp, modifier = Modifier.weight(1f))
                                StatusPillBadge("0% батареи", CyanAccent)
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Настройки → Другие подключения → Частный DNS → Имя хоста:",
                                color = TextMuted,
                                fontSize = 11.5.sp
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(SurfaceDark)
                                    .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "security.cloudflare-dns.com",
                                    color = CyanAccent,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                IconButton(
                                    onClick = {
                                        val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cb.setPrimaryClip(ClipData.newPlainText("Private DNS", "security.cloudflare-dns.com"))
                                        Toast.makeText(context, "Скопировано! Вставьте в Частный DNS", Toast.LENGTH_SHORT).show()
                                    },
                                    modifier = Modifier.size(28.dp)
                                ) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Копировать", tint = CyanAccent, modifier = Modifier.size(16.dp))
                                }
                            }
                            Spacer(modifier = Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = { PermissionHelper.openPrivateDnsSettings(context) },
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, CardBorder)
                            ) {
                                Text("Открыть настройки Частного DNS", color = TextPrimary, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // Menu Row 3: Quick Jump to Manual Site, QR & SMS Scanner Tab
        GlassCard(cornerRadius = 14.dp) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onOpenScanner() }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(CyanAccent.copy(alpha = 0.12f))
                        .border(1.dp, CyanAccent.copy(alpha = 0.3f), RoundedCornerShape(10.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.QrCodeScanner,
                        contentDescription = null,
                        tint = CyanAccent,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Проверка сайта, QR и СМС",
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                    Text(
                        text = "Ручная проверка ссылок, QR-кодов и фейк-1414",
                        color = TextMuted,
                        fontSize = 11.5.sp
                    )
                }
                Icon(
                    imageVector = Icons.Outlined.ChevronRight,
                    contentDescription = null,
                    tint = TextMuted,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))
    }

    if (showFamilyQrScanner) {
        QrScannerDialog(
            onScanned = { rawQr ->
                showFamilyQrScanner = false
                performFamilyPair(rawQr)
            },
            onDismiss = { showFamilyQrScanner = false }
        )
    }
}

@Composable
private fun MinimalistPowerButton(
    enabled: Boolean,
    animatePulse: Boolean,
    ringColor: Color,
    onToggle: () -> Unit
) {
    val pulseScale: Float
    val pulseAlpha: Float
    if (animatePulse) {
        val infinite = rememberInfiniteTransition(label = "vpn_power_pulse")
        pulseScale = infinite.animateFloat(
            initialValue = 0.94f,
            targetValue = 1.07f,
            animationSpec = infiniteRepeatable(
                animation = tween(2000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulse_scale"
        ).value
        pulseAlpha = infinite.animateFloat(
            initialValue = 0.22f,
            targetValue = 0.06f,
            animationSpec = infiniteRepeatable(
                animation = tween(2000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulse_alpha"
        ).value
    } else {
        pulseScale = 1.0f
        pulseAlpha = 0.0f
    }

    Box(
        modifier = Modifier.size(196.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(196.dp)) {
            if (enabled) {
                drawCircle(
                    color = ringColor.copy(alpha = pulseAlpha),
                    radius = (size.minDimension / 2f) * pulseScale
                )
            }
            drawCircle(
                color = if (enabled) ringColor.copy(alpha = 0.14f) else CardBorder.copy(alpha = 0.45f),
                radius = size.minDimension * 0.44f
            )
        }

        Box(
            modifier = Modifier
                .size(150.dp)
                .clip(CircleShape)
                .background(if (enabled) CardDark else SurfaceDark)
                .border(
                    width = if (enabled) 2.5.dp else 1.5.dp,
                    color = if (enabled) ringColor else CardBorder,
                    shape = CircleShape
                )
                .clickable { onToggle() },
            contentAlignment = Alignment.Center
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(
                    imageVector = Icons.Outlined.PowerSettingsNew,
                    contentDescription = if (enabled) "Выключить защиту" else "Включить защиту",
                    tint = if (enabled) ringColor else TextMuted,
                    modifier = Modifier.size(44.dp)
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = if (enabled) "Включено" else "Включить",
                    color = if (enabled) TextPrimary else TextMuted,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    letterSpacing = 0.2.sp
                )
            }
        }
    }
}

@Composable
private fun HeroStatTile(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(CardDark)
            .border(1.dp, CardBorder, RoundedCornerShape(14.dp))
            .padding(vertical = 10.dp, horizontal = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(text = value, color = color, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 18.sp)
        Spacer(modifier = Modifier.height(2.dp))
        Text(text = label, color = TextMuted, fontSize = 11.sp)
    }
}

@Composable
private fun StepBadge(step: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(8.dp))
            .padding(horizontal = 7.dp, vertical = 3.dp)
    ) {
        Text(text = step, color = color, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun SetupModuleCard(
    step: String,
    icon: ImageVector,
    title: String,
    subtitle: String,
    active: Boolean,
    statusLabel: String,
    actionLabel: String,
    onAction: () -> Unit,
    secondaryActionLabel: String? = null,
    onSecondaryAction: (() -> Unit)? = null
) {
    val accent = if (active) SafeGreen else WarnAmber
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(BgDark)
            .border(1.dp, if (active) SafeGreen.copy(alpha = 0.28f) else CardBorder, RoundedCornerShape(10.dp))
            .padding(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            StepBadge(step, accent)
            Spacer(modifier = Modifier.width(8.dp))
            Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(17.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text(title, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp, modifier = Modifier.weight(1f))
            StatusPillBadge(statusLabel, accent)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(subtitle, color = TextMuted, fontSize = 11.5.sp, lineHeight = 16.5.sp)
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = onAction,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, if (active) CardBorder else FocusBorder)
        ) {
            Text(actionLabel, color = if (active) TextSecondary else CyanAccent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
        if (secondaryActionLabel != null && onSecondaryAction != null) {
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedButton(
                onClick = onSecondaryAction,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, WarnAmber.copy(alpha = 0.4f))
            ) {
                Text(secondaryActionLabel, color = WarnAmber, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
