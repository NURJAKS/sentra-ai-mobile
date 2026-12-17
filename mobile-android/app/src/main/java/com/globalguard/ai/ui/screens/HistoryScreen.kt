package com.globalguard.ai.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.ChevronLeft
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.globalguard.ai.data.GlobalGuardRepository
import com.globalguard.ai.data.ScanHistoryItem
import com.globalguard.ai.data.TelegramHistoryItem
import com.globalguard.ai.ui.components.GlassCard
import com.globalguard.ai.ui.components.StatusPillBadge
import com.globalguard.ai.ui.components.verdictAccentColor
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.FocusBorder
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.WarnAmber
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun HistoryScreen(
    repository: GlobalGuardRepository,
    isActive: Boolean = true
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedTab by remember { mutableIntStateOf(0) }
    var history by remember { mutableStateOf<List<ScanHistoryItem>>(emptyList()) }
    var tgHistory by remember { mutableStateOf<List<TelegramHistoryItem>>(emptyList()) }
    var blPageItems by remember { mutableStateOf<List<String>>(emptyList()) }
    var blTotal by remember { mutableIntStateOf(0) }
    var blPage by remember { mutableIntStateOf(1) }
    var blSearch by remember { mutableStateOf("") }
    var wlPageItems by remember { mutableStateOf<List<String>>(emptyList()) }
    var wlTotal by remember { mutableIntStateOf(0) }
    var wlPage by remember { mutableIntStateOf(1) }
    var wlSearch by remember { mutableStateOf("") }
    var isSyncingRules by remember { mutableStateOf(false) }
    var newDomainInput by remember { mutableStateOf("") }
    val pageSize = 15

    fun loadDomainPage(listType: String, page: Int, query: String) {
        scope.launch {
            val (items, total) = repository.getDomainsPage(listType, query, page, pageSize)
            val maxPages = ((total + pageSize - 1) / pageSize).coerceAtLeast(1)
            val clamped = page.coerceIn(1, maxPages)
            if (listType == "blacklist") {
                blPageItems = items
                blTotal = total
                blPage = clamped
            } else {
                wlPageItems = items
                wlTotal = total
                wlPage = clamped
            }
        }
    }

    fun reloadAll() {
        scope.launch {
            coroutineScope {
                val hDef = async { repository.getScanHistory() }
                val tgDef = async { repository.getTelegramHistory() }
                val blDef = async { repository.getDomainsPage("blacklist", blSearch, blPage, pageSize) }
                val wlDef = async { repository.getDomainsPage("whitelist", wlSearch, wlPage, pageSize) }
                history = hDef.await()
                tgHistory = tgDef.await()
                val (bItems, bTot) = blDef.await()
                val (wItems, wTot) = wlDef.await()
                blPageItems = bItems
                blTotal = bTot
                wlPageItems = wItems
                wlTotal = wTot
            }
        }
    }

    LaunchedEffect(isActive) {
        if (isActive) reloadAll()
    }

    val dateFormat = remember { SimpleDateFormat("dd.MM HH:mm", Locale.getDefault()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "history_tab_bar") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("Сайты", "Telegram", "ЧС", "Белый").forEachIndexed { idx, label ->
                    FilterChip(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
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
                            selected = selectedTab == idx,
                            borderColor = CardBorder,
                            selectedBorderColor = FocusBorder
                        )
                    )
                }
            }
        }

        when (selectedTab) {
            0 -> {
                if (history.isEmpty()) {
                    item(key = "empty_sites") {
                        GlassCard(cornerRadius = 14.dp) {
                            Text(
                                text = "История проверок сайтов пуста. Проверьте любой URL во вкладке «Сканер» или откройте сайт в Chrome.",
                                color = TextMuted,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(16.dp)
                            )
                        }
                    }
                } else {
                    items(items = history, key = { "site_${it.id}" }) { item ->
                        val accent = verdictAccentColor(item.action)
                        GlassCard(borderColor = CardBorder, cornerRadius = 14.dp) {
                            Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
                                Box(
                                    modifier = Modifier
                                        .width(3.dp)
                                        .fillMaxHeight()
                                        .background(accent)
                                )
                                Column(modifier = Modifier.weight(1f).padding(14.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = item.domain,
                                            color = TextPrimary,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 13.5.sp,
                                            modifier = Modifier.weight(1f)
                                        )
                                        StatusPillBadge("${item.action.uppercase()} ${item.riskPercent}%", accent)
                                    }
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(item.summary, color = TextMuted, fontSize = 12.sp, maxLines = 3, lineHeight = 17.sp)
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = "${dateFormat.format(Date(item.createdAt))} • ${item.source}",
                                            color = TextMuted,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.5.sp
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                                            IconButton(
                                                onClick = {
                                                    scope.launch {
                                                        repository.addDomainToList(item.domain, "blacklist")
                                                        reloadAll()
                                                        Toast.makeText(context, "${item.domain} добавлен в ЧС", Toast.LENGTH_SHORT).show()
                                                    }
                                                },
                                                modifier = Modifier.size(30.dp)
                                            ) {
                                                Icon(Icons.Outlined.Block, contentDescription = "В ЧС", tint = DangerRed, modifier = Modifier.size(16.dp))
                                            }
                                            IconButton(
                                                onClick = {
                                                    scope.launch {
                                                        repository.addDomainToList(item.domain, "whitelist")
                                                        reloadAll()
                                                        Toast.makeText(context, "${item.domain} в Белом списке", Toast.LENGTH_SHORT).show()
                                                    }
                                                },
                                                modifier = Modifier.size(30.dp)
                                            ) {
                                                Icon(Icons.Outlined.VerifiedUser, contentDescription = "В белый список", tint = SafeGreen, modifier = Modifier.size(16.dp))
                                            }
                                            IconButton(
                                                onClick = {
                                                    scope.launch {
                                                        repository.reportThreat(item.url, "url", item.summary)
                                                        Toast.makeText(context, "Жалоба отправлена в SOC", Toast.LENGTH_SHORT).show()
                                                    }
                                                },
                                                modifier = Modifier.size(30.dp)
                                            ) {
                                                Icon(Icons.Outlined.Flag, contentDescription = "Жалоба", tint = WarnAmber, modifier = Modifier.size(16.dp))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                if (tgHistory.isEmpty()) {
                    item(key = "empty_tg") {
                        GlassCard(cornerRadius = 14.dp) {
                            Text(
                                text = "История проверок Telegram пуста. Проверьте канал, сообщение или скриншот во вкладке «Telegram».",
                                color = TextMuted,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(16.dp)
                            )
                        }
                    }
                } else {
                    items(items = tgHistory, key = { "tg_${it.id}" }) { item ->
                        val accent = verdictAccentColor(item.verdict)
                        GlassCard(borderColor = CardBorder, cornerRadius = 14.dp) {
                            Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
                                Box(modifier = Modifier.width(3.dp).fillMaxHeight().background(accent))
                                Column(modifier = Modifier.weight(1f).padding(14.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = item.title.take(30),
                                            color = TextPrimary,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 13.5.sp,
                                            modifier = Modifier.weight(1f)
                                        )
                                        StatusPillBadge("${item.verdict.uppercase()} ${item.riskPercent}%", accent)
                                    }
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(item.explanation, color = TextMuted, fontSize = 12.sp, maxLines = 3, lineHeight = 17.sp)
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = "${dateFormat.format(Date(item.createdAt))} • ${item.checkType}",
                                            color = TextMuted,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.5.sp
                                        )
                                        IconButton(
                                            onClick = {
                                                scope.launch {
                                                    repository.reportThreat(item.target, "telegram", item.explanation)
                                                    Toast.makeText(context, "Жалоба отправлена в SOC", Toast.LENGTH_SHORT).show()
                                                }
                                            },
                                            modifier = Modifier.size(30.dp)
                                        ) {
                                            Icon(Icons.Outlined.Flag, contentDescription = "Жалоба", tint = WarnAmber, modifier = Modifier.size(16.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            2, 3 -> {
                val isBlacklist = selectedTab == 2
                val listType = if (isBlacklist) "blacklist" else "whitelist"
                val domainList = if (isBlacklist) blPageItems else wlPageItems
                val totalCount = if (isBlacklist) blTotal else wlTotal
                val currentPage = if (isBlacklist) blPage else wlPage
                val searchQuery = if (isBlacklist) blSearch else wlSearch
                val totalPages = ((totalCount + pageSize - 1) / pageSize).coerceAtLeast(1)
                val accent = if (isBlacklist) DangerRed else SafeGreen

                item(key = "header_stats_$listType") {
                    GlassCard(borderColor = accent.copy(alpha = 0.25f), cornerRadius = 12.dp) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (isBlacklist) "База ЧС (АФМ РК / Sentra SOC)" else "Белый список организации",
                                    color = TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp
                                )
                                Text(
                                    text = "Записей: $totalCount • Стр. $currentPage из $totalPages (по $pageSize)",
                                    color = TextMuted,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp
                                )
                            }
                            IconButton(
                                onClick = {
                                    if (!isSyncingRules) {
                                        isSyncingRules = true
                                        scope.launch {
                                            val r = repository.syncRules()
                                            isSyncingRules = false
                                            reloadAll()
                                            val msg = if (r.isSuccess) "База ЧС синхронизирована с SOC" else "Нет связи с сервером — показан офлайн-кэш"
                                            Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                },
                                modifier = Modifier.size(34.dp)
                            ) {
                                Icon(Icons.Outlined.Refresh, contentDescription = "Синхронизировать", tint = CyanAccent, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }

                item(key = "add_domain_row_$listType") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = newDomainInput,
                            onValueChange = { newDomainInput = it },
                            placeholder = {
                                Text(
                                    if (isBlacklist) "casino.xyz или youtube.com/watch?v=..." else "domain.kz",
                                    color = TextMuted,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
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
                        Button(
                            onClick = {
                                val d = newDomainInput.trim()
                                if (d.isNotEmpty()) {
                                    scope.launch {
                                        repository.addDomainToList(d, listType)
                                        newDomainInput = ""
                                        loadDomainPage(listType, 1, if (isBlacklist) blSearch else wlSearch)
                                    }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = accent),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.height(52.dp)
                        ) {
                            Icon(Icons.Outlined.Add, contentDescription = "Добавить", tint = Color.White)
                        }
                    }
                }

                item(key = "search_row_$listType") {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { q ->
                            if (isBlacklist) {
                                blSearch = q
                                blPage = 1
                            } else {
                                wlSearch = q
                                wlPage = 1
                            }
                            loadDomainPage(listType, 1, q)
                        },
                        leadingIcon = {
                            Icon(Icons.Outlined.Search, contentDescription = null, tint = TextMuted, modifier = Modifier.size(18.dp))
                        },
                        placeholder = {
                            Text(
                                if (isBlacklist) "Поиск по домену или URL..." else "Поиск по белому списку...",
                                color = TextMuted,
                                fontSize = 12.5.sp
                            )
                        },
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
                }

                if (domainList.isEmpty()) {
                    item(key = "empty_list_$listType") {
                        GlassCard(cornerRadius = 12.dp) {
                            Text(
                                text = if (searchQuery.isNotBlank()) "Ничего не найдено по запросу «$searchQuery»" else "Список пуст",
                                color = TextMuted,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }
                } else {
                    items(items = domainList, key = { "${listType}_$it" }) { domain ->
                        val isUrlRule = domain.contains("/")
                        GlassCard(borderColor = CardBorder, cornerRadius = 12.dp) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                    Text(
                                        text = domain,
                                        color = TextPrimary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 12.5.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (isBlacklist) {
                                            if (isUrlRule) "АФМ РК • URL-правило (YouTube / Telegram)" else "АФМ РК / Sentra SOC • Домен"
                                        } else {
                                            "Доверенный домен"
                                        },
                                        color = TextMuted,
                                        fontSize = 10.5.sp
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        scope.launch {
                                            repository.removeDomainFromList(domain, listType)
                                            loadDomainPage(listType, currentPage, searchQuery)
                                        }
                                    },
                                    modifier = Modifier.size(32.dp)
                                ) {
                                    Icon(Icons.Outlined.Delete, contentDescription = "Удалить", tint = TextMuted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }

                if (totalPages > 1) {
                    item(key = "pager_$listType") {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp, bottom = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val prev = (currentPage - 1).coerceAtLeast(1)
                                    loadDomainPage(listType, prev, searchQuery)
                                },
                                enabled = currentPage > 1,
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Icon(Icons.Outlined.ChevronLeft, contentDescription = "Назад", modifier = Modifier.size(18.dp))
                                Text("Назад", fontSize = 12.sp)
                            }

                            Text(
                                text = "$currentPage / $totalPages",
                                color = TextPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.sp
                            )

                            OutlinedButton(
                                onClick = {
                                    val next = (currentPage + 1).coerceAtMost(totalPages)
                                    loadDomainPage(listType, next, searchQuery)
                                },
                                enabled = currentPage < totalPages,
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text("Вперёд", fontSize = 12.sp)
                                Icon(Icons.Outlined.ChevronRight, contentDescription = "Вперёд", modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}
