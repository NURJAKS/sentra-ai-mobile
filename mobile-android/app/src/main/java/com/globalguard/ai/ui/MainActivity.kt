package com.globalguard.ai.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.LocationOn
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.globalguard.ai.GlobalGuardApp
import com.globalguard.ai.R
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.service.ChromeUrlAccessibilityService
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.screens.HistoryScreen
import com.globalguard.ai.ui.screens.LawOrderScreen
import com.globalguard.ai.ui.screens.ProtectionScreen
import com.globalguard.ai.ui.screens.ScannerScreen
import com.globalguard.ai.ui.screens.TelegramScreen
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.GlobalGuardTheme
import com.globalguard.ai.ui.theme.SurfaceDark
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary

class MainActivity : ComponentActivity() {

    private val inspectUrlState = mutableStateOf<String?>(null)
    private val inspectSmsState = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
        val repository = (application as GlobalGuardApp).repository

        setContent {
            GlobalGuardTheme {
                GlobalGuardMainShell(
                    repository = repository,
                    inspectUrl = inspectUrlState.value,
                    inspectSms = inspectSmsState.value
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
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val url = intent.getStringExtra("inspect_url")
        if (!url.isNullOrBlank()) {
            inspectUrlState.value = url
        }
        val smsNotif = intent.getStringExtra("inspect_sms_text")
        if (!smsNotif.isNullOrBlank()) {
            inspectSmsState.value = smsNotif
        }
        // Option 3: Share any suspicious SMS / WhatsApp message to Sentra AI via Android Share Sheet
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
            if (!sharedText.isNullOrBlank()) {
                val looksLikeSingleUrl = sharedText.startsWith("http://", true) ||
                    sharedText.startsWith("https://", true)
                if (looksLikeSingleUrl && !sharedText.contains(" ")) {
                    inspectUrlState.value = sharedText
                } else {
                    inspectSmsState.value = sharedText
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GlobalGuardMainShell(
    repository: GlobalGuardRepository,
    inspectUrl: String?,
    inspectSms: String?
) {
    var selectedTab by remember {
        mutableIntStateOf(if (!inspectUrl.isNullOrBlank() || !inspectSms.isNullOrBlank()) 1 else 0)
    }
    var visitedTabs by remember { mutableStateOf(setOf(selectedTab)) }

    fun selectTab(index: Int) {
        selectedTab = index
        if (index !in visitedTabs) {
            visitedTabs = visitedTabs + index
        }
    }

    LaunchedEffect(inspectUrl, inspectSms) {
        if (!inspectUrl.isNullOrBlank() || !inspectSms.isNullOrBlank()) {
            selectTab(1)
        }
    }

    Scaffold(
        containerColor = BgDark,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Image(
                                painter = painterResource(id = R.drawable.ic_sentra_logo),
                                contentDescription = "Qalqan AI",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .size(30.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = when (selectedTab) {
                                    0 -> "Qalqan AI"
                                    1 -> "Сканер • QR • СМС"
                                    2 -> "Заң мен тәртіп • ҚАЗ"
                                    3 -> "Telegram Сканер"
                                    else -> "История и списки"
                                },
                                color = TextPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 18.sp,
                                letterSpacing = (-0.3).sp
                            )
                        }
                    },
                    actions = {
                        Box(modifier = Modifier.padding(end = 14.dp)) {
                            StatusPillBadge("Локальный ИИ", CyanAccent)
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = SurfaceDark
                    )
                )
                HorizontalDivider(color = CardBorder, thickness = 1.dp)
            }
        },
        bottomBar = {
            Column {
                HorizontalDivider(color = CardBorder, thickness = 1.dp)
                NavigationBar(containerColor = SurfaceDark, tonalElevation = 0.dp) {
                    val navColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = CyanAccent,
                        selectedTextColor = CyanAccent,
                        unselectedIconColor = TextMuted,
                        unselectedTextColor = TextMuted,
                        indicatorColor = CyanAccent.copy(alpha = 0.12f)
                    )
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectTab(0) },
                        icon = { Icon(Icons.Outlined.Shield, contentDescription = "Защита") },
                        label = { Text("Защита", fontWeight = FontWeight.SemiBold, fontSize = 10.sp, maxLines = 1) },
                        colors = navColors
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectTab(1) },
                        icon = { Icon(Icons.Outlined.QrCodeScanner, contentDescription = "Сканер") },
                        label = { Text("Сканер", fontWeight = FontWeight.SemiBold, fontSize = 10.sp, maxLines = 1) },
                        colors = navColors
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectTab(2) },
                        icon = { Icon(Icons.Outlined.LocationOn, contentDescription = "Қауіпсіздік") },
                        label = { Text("Карта/ҚАЗ", fontWeight = FontWeight.SemiBold, fontSize = 10.sp, maxLines = 1) },
                        colors = navColors
                    )
                    NavigationBarItem(
                        selected = selectedTab == 3,
                        onClick = { selectTab(3) },
                        icon = { Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = "Telegram") },
                        label = { Text("Telegram", fontWeight = FontWeight.SemiBold, fontSize = 10.sp, maxLines = 1) },
                        colors = navColors
                    )
                    NavigationBarItem(
                        selected = selectedTab == 4,
                        onClick = { selectTab(4) },
                        icon = { Icon(Icons.Outlined.History, contentDescription = "История") },
                        label = { Text("История", fontWeight = FontWeight.SemiBold, fontSize = 10.sp, maxLines = 1) },
                        colors = navColors
                    )
                }
            }
        }
    ) { innerPadding ->
        // Keep-alive tab host: composes each tab lazily on first visit and places ONLY the active tab.
        // Eliminates tab-switch lag, preserves scroll state & WebView map, and prevents overdraw/touch leaks.
        val tabOrder = remember(visitedTabs) { visitedTabs.sorted() }
        val activeIndexInOrder = tabOrder.indexOf(selectedTab).coerceAtLeast(0)
        Layout(
            modifier = Modifier.padding(innerPadding),
            content = {
                tabOrder.forEach { tabIdx ->
                    key(tabIdx) {
                        Box {
                            when (tabIdx) {
                                0 -> ProtectionScreen(
                                    repository = repository,
                                    isActive = selectedTab == 0,
                                    onOpenScanner = { selectTab(1) }
                                )
                                1 -> ScannerScreen(
                                    repository = repository,
                                    initialInspectUrl = inspectUrl,
                                    initialInspectSms = inspectSms
                                )
                                2 -> LawOrderScreen(repository = repository)
                                3 -> TelegramScreen(repository = repository)
                                else -> HistoryScreen(
                                    repository = repository,
                                    isActive = selectedTab == 4
                                )
                            }
                        }
                    }
                }
            }
        ) { measurables, constraints ->
            val activeMeasurable = measurables.getOrNull(activeIndexInOrder)
            val placeable = activeMeasurable?.measure(constraints)
            layout(constraints.maxWidth, constraints.maxHeight) {
                placeable?.placeRelative(0, 0)
            }
        }
    }
}
