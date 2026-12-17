package com.globalguard.ai.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken

class GlobalGuardDbHelper(context: Context) :
    SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    private val appContext = context.applicationContext
    private val gson = Gson()
    private val listType = object : TypeToken<List<String>>() {}.type

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS rules_domains (
                domain TEXT NOT NULL,
                list_type TEXT NOT NULL, -- blacklist, whitelist, official
                source TEXT NOT NULL DEFAULT 'server', -- server, user
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (domain, list_type)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS domain_cache (
                domain TEXT PRIMARY KEY,
                sanitized_url TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_percent INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                short_summary TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                forms_json TEXT NOT NULL,
                provider TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_percent INTEGER NOT NULL,
                summary TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS telegram_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                check_type TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_percent INTEGER NOT NULL,
                title TEXT NOT NULL,
                explanation TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                links_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_rules_list_domain ON rules_domains(list_type, domain)"
        )
        // Seed initial known rules (including AFM RK registry) for instant offline protection
        seedInitialDefaults(db)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        onCreate(db)
    }

    private fun normalizeRuleEntry(raw: String): String {
        val trimmed = raw.trim().removePrefix("https://").removePrefix("http://").removePrefix("www.").trimEnd('/')
        if (trimmed.isEmpty()) return ""
        return if (trimmed.contains("/")) {
            val host = trimmed.substringBefore("/").lowercase()
            val rest = trimmed.substringAfter("/")
            if (host in SHARED_PLATFORM_HOSTS && rest.isNotBlank()) "$host/$rest" else host
        } else {
            trimmed.lowercase()
        }
    }

    private fun loadBundledAfmBlacklist(): List<String> {
        return runCatching {
            appContext.assets.open("afm_blacklist.json").bufferedReader().use { reader ->
                gson.fromJson<List<String>>(reader.readText(), listType) ?: emptyList()
            }
        }.getOrDefault(listOf("halykbank-kz.netlify.app", "bankffin-kz.netlify.app"))
    }

    private fun seedInitialDefaults(db: SQLiteDatabase) {
        val now = System.currentTimeMillis()
        val initialBlacklist = loadBundledAfmBlacklist()
        val initialWhitelist = listOf("kaspi.kz", "halykbank.kz", "egov.kz", "google.com")
        db.beginTransaction()
        try {
            for (raw in initialBlacklist) {
                val d = normalizeRuleEntry(raw)
                if (d.isEmpty()) continue
                val cv = ContentValues().apply {
                    put("domain", d)
                    put("list_type", "blacklist")
                    put("source", "server")
                    put("updated_at", now)
                }
                db.insertWithOnConflict("rules_domains", null, cv, SQLiteDatabase.CONFLICT_IGNORE)
            }
            for (d in initialWhitelist) {
                val cv = ContentValues().apply {
                    put("domain", d)
                    put("list_type", "whitelist")
                    put("source", "server")
                    put("updated_at", now)
                }
                db.insertWithOnConflict("rules_domains", null, cv, SQLiteDatabase.CONFLICT_IGNORE)
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun replaceServerRules(blacklist: List<String>, whitelist: List<String>, official: List<String>) {
        val db = writableDatabase
        val now = System.currentTimeMillis()
        db.beginTransaction()
        try {
            db.delete("rules_domains", "source = ?", arrayOf("server"))
            fun insertAll(items: List<String>, type: String) {
                for (raw in items) {
                    val clean = normalizeRuleEntry(raw)
                    if (clean.isEmpty()) continue
                    val cv = ContentValues().apply {
                        put("domain", clean)
                        put("list_type", type)
                        put("source", "server")
                        put("updated_at", now)
                    }
                    db.insertWithOnConflict("rules_domains", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                }
            }
            insertAll(blacklist, "blacklist")
            insertAll(whitelist, "whitelist")
            insertAll(official, "official")
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun addUserDomain(domain: String, listType: String) {
        val clean = normalizeRuleEntry(domain)
        if (clean.isEmpty()) return
        if (listType == "blacklist" && clean.lowercase() in SHARED_PLATFORM_HOSTS) return
        val db = writableDatabase
        // Remove from opposite list if present
        val opposite = if (listType == "blacklist") "whitelist" else "blacklist"
        db.delete("rules_domains", "domain = ? AND list_type = ?", arrayOf(clean, opposite))
        val cv = ContentValues().apply {
            put("domain", clean)
            put("list_type", listType)
            put("source", "user")
            put("updated_at", System.currentTimeMillis())
        }
        db.insertWithOnConflict("rules_domains", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun removeDomain(domain: String, listType: String) {
        writableDatabase.delete("rules_domains", "domain = ? AND list_type = ?", arrayOf(domain, listType))
    }

    fun getDomainsByList(listType: String): List<String> {
        val res = mutableListOf<String>()
        readableDatabase.rawQuery(
            "SELECT domain FROM rules_domains WHERE list_type = ? ORDER BY domain ASC",
            arrayOf(listType)
        ).use { cursor ->
            while (cursor.moveToNext()) {
                res.add(cursor.getString(0))
            }
        }
        return res
    }

    fun getDomainsPage(listType: String, query: String = "", limit: Int = 15, offset: Int = 0): List<String> {
        val res = mutableListOf<String>()
        val cleanQ = query.trim().lowercase()
        val sql = if (cleanQ.isNotEmpty()) {
            "SELECT domain FROM rules_domains WHERE list_type = ? AND LOWER(domain) LIKE ? ORDER BY domain ASC LIMIT ? OFFSET ?"
        } else {
            "SELECT domain FROM rules_domains WHERE list_type = ? ORDER BY domain ASC LIMIT ? OFFSET ?"
        }
        val args = if (cleanQ.isNotEmpty()) {
            arrayOf(listType, "%$cleanQ%", limit.toString(), offset.toString())
        } else {
            arrayOf(listType, limit.toString(), offset.toString())
        }
        readableDatabase.rawQuery(sql, args).use { cursor ->
            while (cursor.moveToNext()) {
                res.add(cursor.getString(0))
            }
        }
        return res
    }

    fun getDomainsCount(listType: String, query: String = ""): Int {
        val cleanQ = query.trim().lowercase()
        val sql = if (cleanQ.isNotEmpty()) {
            "SELECT COUNT(*) FROM rules_domains WHERE list_type = ? AND LOWER(domain) LIKE ?"
        } else {
            "SELECT COUNT(*) FROM rules_domains WHERE list_type = ?"
        }
        val args = if (cleanQ.isNotEmpty()) {
            arrayOf(listType, "%$cleanQ%")
        } else {
            arrayOf(listType)
        }
        readableDatabase.rawQuery(sql, args).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getInt(0) else 0
        }
    }

    fun isDomainInList(host: String, listType: String): Boolean {
        val clean = host.lowercase().removePrefix("www.")
        val items = getDomainsByList(listType)
        return items.any { entry ->
            val b = entry.lowercase()
            !b.contains("/") && (clean == b || clean.endsWith(".$b"))
        }
    }

    fun isUrlOrDomainInList(rawUrl: String, host: String, listType: String): Boolean {
        val cleanHost = host.lowercase().removePrefix("www.")
        val normFull = rawUrl.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("www.")
            .trimEnd('/')
            .lowercase()
        val items = getDomainsByList(listType)
        return items.any { entry ->
            val b = entry.lowercase().trimEnd('/')
            if (b.contains("/")) {
                normFull == b || normFull.startsWith("$b/") || normFull.startsWith("$b&") || normFull.startsWith("$b?")
            } else {
                cleanHost == b || cleanHost.endsWith(".$b")
            }
        }
    }

    fun getCachedDomain(host: String, ttlMillis: Long): MobileCheckUrlResponse? {
        val clean = host.lowercase().removePrefix("www.")
        readableDatabase.rawQuery(
            "SELECT sanitized_url, action, risk_percent, verdict, short_summary, reasons_json, forms_json, provider, updated_at FROM domain_cache WHERE domain = ?",
            arrayOf(clean)
        ).use { c ->
            if (!c.moveToFirst()) return null
            val updatedAt = c.getLong(8)
            if (System.currentTimeMillis() - updatedAt > ttlMillis) return null
            val reasons: List<String> = runCatching { gson.fromJson<List<String>>(c.getString(5), listType) }.getOrDefault(emptyList())
            val forms: FormsDetectedDto = runCatching { gson.fromJson(c.getString(6), FormsDetectedDto::class.java) }.getOrDefault(FormsDetectedDto())
            val action = c.getString(1)
            return MobileCheckUrlResponse(
                sanitizedUrl = c.getString(0),
                domain = clean,
                action = action,
                safe = action == "allow",
                riskPercent = c.getInt(2),
                verdict = c.getString(3),
                shortSummary = c.getString(4),
                reasons = reasons,
                formsDetected = forms,
                cached = true,
                provider = c.getString(7)
            )
        }
    }

    fun putCachedDomain(resp: MobileCheckUrlResponse) {
        val clean = resp.domain.lowercase().removePrefix("www.")
        if (clean.isEmpty()) return
        val cv = ContentValues().apply {
            put("domain", clean)
            put("sanitized_url", resp.sanitizedUrl)
            put("action", resp.action)
            put("risk_percent", resp.riskPercent)
            put("verdict", resp.verdict)
            put("short_summary", resp.shortSummary)
            put("reasons_json", gson.toJson(resp.reasons))
            put("forms_json", gson.toJson(resp.formsDetected))
            put("provider", resp.provider)
            put("updated_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict("domain_cache", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun insertScanHistory(resp: MobileCheckUrlResponse, source: String) {
        val cv = ContentValues().apply {
            put("url", resp.sanitizedUrl)
            put("domain", resp.domain)
            put("action", resp.action)
            put("risk_percent", resp.riskPercent)
            put("summary", resp.shortSummary)
            put("source", source)
            put("created_at", System.currentTimeMillis())
        }
        writableDatabase.insert("scan_history", null, cv)
    }

    fun getScanHistory(limit: Int = 50): List<ScanHistoryItem> {
        val res = mutableListOf<ScanHistoryItem>()
        readableDatabase.rawQuery(
            "SELECT id, url, domain, action, risk_percent, summary, source, created_at FROM scan_history ORDER BY created_at DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                res.add(
                    ScanHistoryItem(
                        id = c.getLong(0),
                        url = c.getString(1),
                        domain = c.getString(2),
                        action = c.getString(3),
                        riskPercent = c.getInt(4),
                        summary = c.getString(5),
                        source = c.getString(6),
                        createdAt = c.getLong(7)
                    )
                )
            }
        }
        return res
    }

    fun insertTelegramHistory(resp: TelegramCheckResponse) {
        val cv = ContentValues().apply {
            put("target", resp.target)
            put("check_type", resp.checkType)
            put("verdict", resp.verdict)
            put("risk_percent", resp.riskPercent)
            put("title", resp.title ?: resp.target)
            put("explanation", resp.explanation)
            put("reasons_json", gson.toJson(resp.reasons))
            put("links_json", gson.toJson(resp.extractedLinks))
            put("created_at", System.currentTimeMillis())
        }
        writableDatabase.insert("telegram_history", null, cv)
    }

    fun getTelegramHistory(limit: Int = 30): List<TelegramHistoryItem> {
        val res = mutableListOf<TelegramHistoryItem>()
        readableDatabase.rawQuery(
            "SELECT id, target, check_type, verdict, risk_percent, title, explanation, reasons_json, links_json, created_at FROM telegram_history ORDER BY created_at DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val reasons: List<String> = runCatching { gson.fromJson<List<String>>(c.getString(7), listType) }.getOrDefault(emptyList())
                val links: List<String> = runCatching { gson.fromJson<List<String>>(c.getString(8), listType) }.getOrDefault(emptyList())
                res.add(
                    TelegramHistoryItem(
                        id = c.getLong(0),
                        target = c.getString(1),
                        checkType = c.getString(2),
                        verdict = c.getString(3),
                        riskPercent = c.getInt(4),
                        title = c.getString(5),
                        explanation = c.getString(6),
                        reasons = reasons,
                        extractedLinks = links,
                        createdAt = c.getLong(9)
                    )
                )
            }
        }
        return res
    }

    fun getStats(lastSyncMillis: Long): ProtectionStats {
        fun countByAction(action: String): Int {
            readableDatabase.rawQuery(
                "SELECT COUNT(*) FROM scan_history WHERE action = ?",
                arrayOf(action)
            ).use { c ->
                return if (c.moveToFirst()) c.getInt(0) else 0
            }
        }
        fun countList(listType: String): Int {
            readableDatabase.rawQuery(
                "SELECT COUNT(*) FROM rules_domains WHERE list_type = ?",
                arrayOf(listType)
            ).use { c ->
                return if (c.moveToFirst()) c.getInt(0) else 0
            }
        }
        return ProtectionStats(
            blockedCount = countByAction("block"),
            warnedCount = countByAction("warn"),
            safeCount = countByAction("allow"),
            blacklistedDomainsCount = countList("blacklist"),
            whitelistedDomainsCount = countList("whitelist"),
            lastRulesSyncMillis = lastSyncMillis
        )
    }

    companion object {
        private const val DB_NAME = "globalguard.db"
        private const val DB_VERSION = 2
        private val SHARED_PLATFORM_HOSTS = setOf(
            "youtube.com", "youtu.be", "t.me", "telegram.me", "vk.com", "instagram.com", "tiktok.com"
        )
    }
}
