package com.globalguard.ai.data

import android.net.Uri
import java.util.Locale

data class SanitizedUrl(
    val sanitizedUrl: String,
    val host: String
)

/**
 * Privacy-by-Design sanitizer: strips query parameters, fragments, and user credentials
 * before sending any URL to the GlobalGuard AI server.
 */
object UrlSanitizer {

    private val ignoredHosts = setOf(
        "localhost",
        "127.0.0.1",
        "newtab",
        "chrome",
        "about"
    )

    fun sanitize(rawInput: String?): SanitizedUrl? {
        val trimmed = rawInput?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.contains(" ")) return null
        val lower = trimmed.lowercase(Locale.ROOT)
        if (lower.startsWith("chrome://") ||
            lower.startsWith("about:") ||
            lower.startsWith("file://") ||
            lower.startsWith("javascript:") ||
            lower.startsWith("data:")
        ) {
            return null
        }

        val withScheme = if (lower.startsWith("http://") || lower.startsWith("https://")) {
            trimmed
        } else {
            "https://$trimmed"
        }

        return try {
            val uri = Uri.parse(withScheme)
            val scheme = (uri.scheme ?: "https").lowercase(Locale.ROOT)
            if (scheme != "http" && scheme != "https") return null
            val rawHost = uri.host?.lowercase(Locale.ROOT)?.trim() ?: return null
            if (rawHost.isEmpty() || !rawHost.contains(".") || rawHost in ignoredHosts) {
                return null
            }
            val cleanHost = rawHost.removePrefix("www.")
            val portPart = if (uri.port != -1 && uri.port != 80 && uri.port != 443) ":${uri.port}" else ""
            val path = uri.encodedPath?.takeIf { it.isNotEmpty() } ?: "/"
            SanitizedUrl(
                sanitizedUrl = "$scheme://$rawHost$portPart$path",
                host = cleanHost
            )
        } catch (_: Exception) {
            null
        }
    }
}
