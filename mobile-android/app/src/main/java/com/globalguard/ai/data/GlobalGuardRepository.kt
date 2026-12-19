package com.globalguard.ai.data

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.RequestBody.Companion.toRequestBody

class GlobalGuardRepository(private val context: Context) {

    private val db = GlobalGuardDbHelper(context.applicationContext)
    private val prefs = context.getSharedPreferences("globalguard_prefs", Context.MODE_PRIVATE)
    private val api = ApiClient.api

    suspend fun syncRules(): Result<RulesSyncResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val response = api.syncRules()
            db.replaceServerRules(
                blacklist = response.blacklistDomains,
                whitelist = response.whitelistDomains,
                official = response.officialDomains
            )
            prefs.edit().putLong("last_rules_sync", System.currentTimeMillis()).apply()
            response
        }
    }

    suspend fun checkUrl(
        rawUrl: String,
        source: String = "mobile",
        forceRefresh: Boolean = false
    ): Result<MobileCheckUrlResponse> = withContext(Dispatchers.IO) {
        val sanitized = UrlSanitizer.sanitize(rawUrl)
            ?: return@withContext Result.failure(IllegalArgumentException("Некорректный адрес сайта"))

        val familyDeviceId = if (ShieldPrefs.isFamilyPaired(context)) {
            ShieldPrefs.getOrCreateDeviceId(context)
        } else {
            null
        }

        // 1. Instant <5ms local SQLite blacklist check (domains + specific YouTube/Telegram URLs)
        if (!forceRefresh && (db.isUrlOrDomainInList(rawUrl, sanitized.host, "blacklist") ||
                    db.isUrlOrDomainInList(sanitized.sanitizedUrl, sanitized.host, "blacklist"))
        ) {
            val localBlock = MobileCheckUrlResponse(
                sanitizedUrl = sanitized.sanitizedUrl,
                domain = sanitized.host,
                action = "block",
                safe = false,
                riskPercent = 98,
                verdict = "опасно",
                shortSummary = "Ресурс ${sanitized.host} находится в чёрном списке Qalqan AI / АФМ РК (фишинг или запрещённое онлайн-казино).",
                reasons = listOf("Обнаружен в локальной базе угроз Qalqan AI / реестре АФМ РК"),
                cached = true,
                provider = "local_sqlite"
            )
            db.insertScanHistory(localBlock, source)
            if (familyDeviceId != null) {
                runCatching {
                    api.sendFamilyAlert(
                        FamilyAlertRequest(
                            deviceId = familyDeviceId,
                            threatType = "url",
                            target = sanitized.sanitizedUrl,
                            riskPercent = 98,
                            summary = localBlock.shortSummary
                        )
                    )
                }
            }
            return@withContext Result.success(localBlock)
        }

        // 2. Instant local SQLite cache check (12h TTL)
        if (!forceRefresh) {
            val cached = db.getCachedDomain(sanitized.host, 12L * 60L * 60L * 1000L)
            if (cached != null) {
                db.insertScanHistory(cached, source)
                if (familyDeviceId != null && cached.action == "block" && cached.riskPercent >= 80) {
                    runCatching {
                        api.sendFamilyAlert(
                            FamilyAlertRequest(
                                deviceId = familyDeviceId,
                                threatType = "url",
                                target = sanitized.sanitizedUrl,
                                riskPercent = cached.riskPercent,
                                summary = cached.shortSummary
                            )
                        )
                    }
                }
                return@withContext Result.success(cached)
            }
        }

        // 3. Call shared Sentra AI backend (fetches public HTML + forms + Gemini AI)
        runCatching {
            val response = api.checkUrl(
                MobileCheckUrlRequest(
                    url = sanitized.sanitizedUrl,
                    source = source,
                    forceRefresh = forceRefresh,
                    deviceId = familyDeviceId
                )
            )
            db.putCachedDomain(response)
            db.insertScanHistory(response, source)
            if (response.action == "block" && response.riskPercent >= 85) {
                db.addUserDomain(response.domain, "blacklist")
            }
            response
        }.recoverCatching { err ->
            // Offline fallback: allow official/whitelisted domains safely
            if (db.isDomainInList(sanitized.host, "whitelist") || db.isDomainInList(sanitized.host, "official")) {
                val safeFallback = MobileCheckUrlResponse(
                    sanitizedUrl = sanitized.sanitizedUrl,
                    domain = sanitized.host,
                    action = "allow",
                    safe = true,
                    riskPercent = 5,
                    verdict = "безопасно",
                    shortSummary = "Официальный / проверенный домен из локальной базы Qalqan AI (офлайн-режим).",
                    reasons = emptyList(),
                    cached = true,
                    provider = "local_sqlite"
                )
                db.insertScanHistory(safeFallback, source)
                safeFallback
            } else {
                throw err
            }
        }
    }

    suspend fun analyzeTelegramChannel(target: String): Result<TelegramCheckResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                val res = api.analyzeTelegramChannel(TelegramChannelRequest(target.trim()))
                db.insertTelegramHistory(res)
                res
            }
        }

    suspend fun analyzeTelegramMessages(
        messages: List<String>,
        senderHint: String? = null
    ): Result<TelegramCheckResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val res = api.analyzeTelegramMessages(
                TelegramMessagesRequest(messages = messages, senderHint = senderHint)
            )
            db.insertTelegramHistory(res)
            res
        }
    }

    suspend fun analyzeTelegramScreenshot(
        imageUri: Uri,
        caption: String = ""
    ): Result<TelegramCheckResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val resolver = context.contentResolver
            val mimeType = resolver.getType(imageUri) ?: "image/jpeg"
            val bytes = resolver.openInputStream(imageUri)?.use { it.readBytes() }
                ?: throw IllegalStateException("Не удалось прочитать изображение")
            val fileBody = bytes.toRequestBody(mimeType.toMediaTypeOrNull())
            val filePart = MultipartBody.Part.createFormData("file", "telegram_screenshot.jpg", fileBody)
            val captionBody = caption.toRequestBody("text/plain".toMediaTypeOrNull())
            val res = api.analyzeTelegramScreenshot(filePart, captionBody)
            db.insertTelegramHistory(res)
            res
        }
    }

    suspend fun reportThreat(target: String, targetType: String, reason: String?): Result<MobileReportResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                api.reportThreat(MobileReportRequest(target = target, targetType = targetType, reason = reason))
            }
        }

    suspend fun checkSms(
        sender: String,
        message: String,
        appSource: String = "sms"
    ): Result<MobileSmsCheckResponse> = withContext(Dispatchers.IO) {
        val familyDeviceId = if (ShieldPrefs.isFamilyPaired(context)) {
            ShieldPrefs.getOrCreateDeviceId(context)
        } else {
            null
        }
        runCatching {
            api.checkSms(
                MobileSmsCheckRequest(
                    sender = sender.trim(),
                    message = message.trim(),
                    appSource = appSource,
                    deviceId = familyDeviceId
                )
            )
        }
    }

    suspend fun pairFamilyShield(
        rawQrOrCode: String,
        protectedName: String,
        protectedPhone: String
    ): Result<FamilyPairResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val trimmed = rawQrOrCode.trim()
            val code = if (trimmed.startsWith("sentra://", ignoreCase = true) || trimmed.startsWith("qalqan://", ignoreCase = true)) {
                Uri.parse(trimmed).getQueryParameter("code")?.trim().orEmpty()
            } else {
                trimmed
            }.uppercase()
            if (code.length < 4) {
                throw IllegalArgumentException("Неверный QR или код привязки Семейного щита")
            }
            val deviceId = ShieldPrefs.getOrCreateDeviceId(context)
            val res = api.pairFamilyShield(
                FamilyPairRequest(
                    pairingCode = code,
                    deviceId = deviceId,
                    protectedName = protectedName.ifBlank { "Мама / Родитель" },
                    protectedPhone = protectedPhone.ifBlank { null }
                )
            )
            if (res.success) {
                ShieldPrefs.saveFamilyPairing(
                    context = context,
                    guardianName = res.guardianName.ifBlank { "Опекун Telegram" },
                    protectedName = res.protectedName.ifBlank { protectedName },
                    protectedPhone = protectedPhone
                )
            }
            res
        }
    }

    suspend fun sendFamilyAlert(
        threatType: String,
        target: String,
        riskPercent: Int,
        summary: String
    ): Result<MobileReportResponse> = withContext(Dispatchers.IO) {
        runCatching {
            if (!ShieldPrefs.isFamilyPaired(context)) {
                return@runCatching MobileReportResponse(false, "Семейный щит не привязан")
            }
            api.sendFamilyAlert(
                FamilyAlertRequest(
                    deviceId = ShieldPrefs.getOrCreateDeviceId(context),
                    threatType = threatType,
                    target = target,
                    riskPercent = riskPercent,
                    summary = summary
                )
            )
        }
    }

    suspend fun getScanHistory(): List<ScanHistoryItem> = withContext(Dispatchers.IO) {
        db.getScanHistory(60)
    }

    suspend fun getTelegramHistory(): List<TelegramHistoryItem> = withContext(Dispatchers.IO) {
        db.getTelegramHistory(30)
    }

    suspend fun getBlacklist(): List<String> = withContext(Dispatchers.IO) {
        db.getDomainsByList("blacklist")
    }

    suspend fun getWhitelist(): List<String> = withContext(Dispatchers.IO) {
        db.getDomainsByList("whitelist")
    }

    suspend fun getDomainsPage(
        listType: String,
        query: String = "",
        page: Int = 1,
        pageSize: Int = 15
    ): Pair<List<String>, Int> = withContext(Dispatchers.IO) {
        val safePage = page.coerceAtLeast(1)
        val total = db.getDomainsCount(listType, query)
        val totalPages = ((total + pageSize - 1) / pageSize).coerceAtLeast(1)
        val clampedPage = safePage.coerceAtMost(totalPages)
        val offset = (clampedPage - 1) * pageSize
        val items = db.getDomainsPage(listType, query, pageSize, offset)
        Pair(items, total)
    }

    suspend fun addDomainToList(domain: String, listType: String) = withContext(Dispatchers.IO) {
        db.addUserDomain(domain, listType)
    }

    suspend fun removeDomainFromList(domain: String, listType: String) = withContext(Dispatchers.IO) {
        db.removeDomain(domain, listType)
    }

    suspend fun getStats(): ProtectionStats = withContext(Dispatchers.IO) {
        val lastSync = prefs.getLong("last_rules_sync", 0L)
        db.getStats(lastSync)
    }

    suspend fun getHazardZones(category: String? = null): Result<HazardListResponse> = withContext(Dispatchers.IO) {
        runCatching { api.getHazardZones(category) }
    }

    suspend fun createHazardZone(
        title: String,
        category: String,
        address: String,
        lat: Double,
        lng: Double,
        description: String
    ): Result<HazardZoneItem> = withContext(Dispatchers.IO) {
        runCatching {
            api.createHazardZone(
                HazardZoneCreateRequest(
                    title = title,
                    category = category,
                    severity = "high",
                    city = "Қызылорда",
                    address = address,
                    lat = lat,
                    lng = lng,
                    radiusM = 260,
                    description = description,
                    source = "mobile_citizen"
                )
            )
        }
    }

    suspend fun confirmHazardZone(id: Int): Result<MobileReportResponse> = withContext(Dispatchers.IO) {
        runCatching { api.confirmHazardZone(id) }
    }

    suspend fun askKzFraudAssistant(
        question: String,
        callerNumber: String = "",
        scenario: String? = null
    ): Result<KzFraudAssistantResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val deviceId = if (ShieldPrefs.isFamilyPaired(context)) {
                ShieldPrefs.getOrCreateDeviceId(context)
            } else null
            api.askKzFraudAssistant(
                KzFraudAssistantRequest(
                    question = question,
                    callerNumber = callerNumber,
                    scenario = scenario,
                    deviceId = deviceId
                )
            )
        }
    }
}
