package com.globalguard.ai.data

import android.content.Context
import android.net.Uri
import org.json.JSONObject

data class TdlibLocalConfig(
    val enabled: Boolean = false,
    val apiId: String = "",
    val apiHash: String = "",
    val phoneNumber: String = ""
) {
    val isConfigured: Boolean
        get() = apiId.trim().all { it.isDigit() } && apiId.trim().length >= 5 && apiHash.trim().length >= 16
}

/**
 * Local-only storage for optional TDLib Advanced Mode ("Deep Private Channel Inspection").
 * Credentials and session metadata are stored strictly on-device and never uploaded to any server.
 */
class TdlibConfigStore(context: Context) {

    private val prefs = context.getSharedPreferences("globalguard_tdlib_local", Context.MODE_PRIVATE)

    fun load(): TdlibLocalConfig {
        return TdlibLocalConfig(
            enabled = prefs.getBoolean("enabled", false),
            apiId = prefs.getString("api_id", "") ?: "",
            apiHash = prefs.getString("api_hash", "") ?: "",
            phoneNumber = prefs.getString("phone_number", "") ?: ""
        )
    }

    fun save(config: TdlibLocalConfig) {
        prefs.edit()
            .putBoolean("enabled", config.enabled)
            .putString("api_id", config.apiId.trim())
            .putString("api_hash", config.apiHash.trim())
            .putString("phone_number", config.phoneNumber.trim())
            .apply()
    }

    fun clear() {
        prefs.edit().clear().apply()
    }

    companion object {
        const val OPEN_SOURCE_CLIENT_URL = "https://github.com/NURJAKS/sentra-ai-mobile"

        /**
         * Parses an exported Telegram private channel/chat file (.json / .txt / .html) locally on-device
         * and returns up to 20 recent message texts + channel name for deep batch scam analysis.
         */
        fun parseExportedTelegramFile(context: Context, uri: Uri): Pair<String, List<String>> {
            val raw = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use {
                it.readText()
            }.orEmpty().trim()
            if (raw.isEmpty()) return "Экспорт приватного канала" to emptyList()

            // 1. Telegram Desktop JSON export format (result.json)
            if (raw.startsWith("{")) {
                runCatching {
                    val root = JSONObject(raw)
                    val title = root.optString("name", "Приватный канал (JSON)")
                    val arr = root.optJSONArray("messages")
                    if (arr != null) {
                        val msgs = mutableListOf<String>()
                        val start = maxOf(0, arr.length() - 35)
                        for (i in start until arr.length()) {
                            val item = arr.optJSONObject(i) ?: continue
                            val textNode = item.opt("text")
                            val extracted = when (textNode) {
                                is String -> textNode
                                is org.json.JSONArray -> buildString {
                                    for (j in 0 until textNode.length()) {
                                        val part = textNode.opt(j)
                                        when (part) {
                                            is String -> append(part)
                                            is JSONObject -> append(part.optString("text", ""))
                                        }
                                    }
                                }
                                else -> ""
                            }.trim()
                            if (extracted.length >= 6) {
                                msgs.add(extracted.take(1200))
                            }
                        }
                        if (msgs.isNotEmpty()) {
                            return title to msgs.takeLast(20)
                        }
                    }
                }
            }

            // 2. HTML export or plain TXT export fallback
            val stripped = raw
                .replace(Regex("<script[\\s\\S]*?</script>", RegexOption.IGNORE_CASE), " ")
                .replace(Regex("<style[\\s\\S]*?</style>", RegexOption.IGNORE_CASE), " ")
                .replace(Regex("<[^>]+>"), "\n")
                .lines()
                .map { it.trim() }
                .filter { it.length >= 12 }
                .takeLast(20)

            return "Приватный канал (Экспорт)" to stripped
        }
    }
}
