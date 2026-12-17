package com.globalguard.ai.data

import com.google.gson.annotations.SerializedName

data class RulesSyncResponse(
    @SerializedName("blacklist_domains") val blacklistDomains: List<String> = emptyList(),
    @SerializedName("whitelist_domains") val whitelistDomains: List<String> = emptyList(),
    @SerializedName("official_domains") val officialDomains: List<String> = emptyList(),
    @SerializedName("suspicious_tlds") val suspiciousTlds: List<String> = emptyList(),
    @SerializedName("updated_at") val updatedAt: String? = null
)

data class MobileCheckUrlRequest(
    @SerializedName("url") val url: String,
    @SerializedName("source") val source: String = "mobile",
    @SerializedName("force_refresh") val forceRefresh: Boolean = false,
    @SerializedName("device_id") val deviceId: String? = null
)

data class MobileSmsCheckRequest(
    @SerializedName("sender") val sender: String = "",
    @SerializedName("message") val message: String,
    @SerializedName("app_source") val appSource: String = "sms",
    @SerializedName("device_id") val deviceId: String? = null
)

data class MobileSmsCheckResponse(
    @SerializedName("verdict") val verdict: String = "suspicious", // safe, suspicious, scam
    @SerializedName("risk_percent") val riskPercent: Int = 0,
    @SerializedName("is_scam") val isScam: Boolean = false,
    @SerializedName("category") val category: String = "general",
    @SerializedName("explanation") val explanation: String = "",
    @SerializedName("reasons") val reasons: List<String> = emptyList(),
    @SerializedName("extracted_links") val extractedLinks: List<String> = emptyList(),
    @SerializedName("provider") val provider: String = "heuristic",
    @SerializedName("family_alert_sent") val familyAlertSent: Boolean = false
)

data class FamilyPairRequest(
    @SerializedName("pairing_code") val pairingCode: String,
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("protected_name") val protectedName: String = "Мама / Родитель",
    @SerializedName("protected_phone") val protectedPhone: String? = null
)

data class FamilyPairResponse(
    @SerializedName("success") val success: Boolean = false,
    @SerializedName("guardian_name") val guardianName: String = "",
    @SerializedName("protected_name") val protectedName: String = "",
    @SerializedName("message") val message: String = ""
)

data class FamilyAlertRequest(
    @SerializedName("device_id") val deviceId: String,
    @SerializedName("threat_type") val threatType: String = "url",
    @SerializedName("target") val target: String,
    @SerializedName("risk_percent") val riskPercent: Int = 95,
    @SerializedName("summary") val summary: String? = null
)

data class FormsDetectedDto(
    @SerializedName("form_count") val formCount: Int = 0,
    @SerializedName("has_password_field") val hasPasswordField: Boolean = false,
    @SerializedName("has_card_field") val hasCardField: Boolean = false,
    @SerializedName("has_otp_sms_field") val hasOtpSmsField: Boolean = false,
    @SerializedName("has_identity_field") val hasIdentityField: Boolean = false
)

data class MobileCheckUrlResponse(
    @SerializedName("sanitized_url") val sanitizedUrl: String = "",
    @SerializedName("domain") val domain: String = "",
    @SerializedName("action") val action: String = "allow", // allow, warn, block
    @SerializedName("safe") val safe: Boolean = true,
    @SerializedName("risk_percent") val riskPercent: Int = 0,
    @SerializedName("verdict") val verdict: String = "безопасно",
    @SerializedName("short_summary") val shortSummary: String = "",
    @SerializedName("reasons") val reasons: List<String> = emptyList(),
    @SerializedName("safety_points") val safetyPoints: List<String> = emptyList(),
    @SerializedName("forms_detected") val formsDetected: FormsDetectedDto = FormsDetectedDto(),
    @SerializedName("cached") val cached: Boolean = false,
    @SerializedName("provider") val provider: String = "rules",
    @SerializedName("incident_id") val incidentId: Int? = null
)

data class MobileReportRequest(
    @SerializedName("target") val target: String,
    @SerializedName("target_type") val targetType: String = "url",
    @SerializedName("reason") val reason: String? = null
)

data class MobileReportResponse(
    @SerializedName("success") val success: Boolean = false,
    @SerializedName("message") val message: String = ""
)

data class TelegramChannelRequest(
    @SerializedName("target") val target: String
)

data class TelegramMessagesRequest(
    @SerializedName("messages") val messages: List<String>,
    @SerializedName("sender_hint") val senderHint: String? = null
)

data class TelegramCheckResponse(
    @SerializedName("id") val id: Int? = null,
    @SerializedName("target") val target: String = "",
    @SerializedName("check_type") val checkType: String = "public_channel",
    @SerializedName("verdict") val verdict: String = "suspicious", // safe, suspicious, scam
    @SerializedName("risk_percent") val riskPercent: Int = 0,
    @SerializedName("title") val title: String? = null,
    @SerializedName("explanation") val explanation: String = "",
    @SerializedName("reasons") val reasons: List<String> = emptyList(),
    @SerializedName("extracted_links") val extractedLinks: List<String> = emptyList(),
    @SerializedName("provider") val provider: String = "heuristic",
    @SerializedName("timestamp") val timestamp: String? = null
)

data class ScanHistoryItem(
    val id: Long,
    val url: String,
    val domain: String,
    val action: String,
    val riskPercent: Int,
    val summary: String,
    val source: String,
    val createdAt: Long
)

data class TelegramHistoryItem(
    val id: Long,
    val target: String,
    val checkType: String,
    val verdict: String,
    val riskPercent: Int,
    val title: String,
    val explanation: String,
    val reasons: List<String>,
    val extractedLinks: List<String>,
    val createdAt: Long
)

data class ProtectionStats(
    val blockedCount: Int,
    val warnedCount: Int,
    val safeCount: Int,
    val blacklistedDomainsCount: Int,
    val whitelistedDomainsCount: Int,
    val lastRulesSyncMillis: Long
)

data class HazardZoneItem(
    @SerializedName("id") val id: Int = 0,
    @SerializedName("title") val title: String = "",
    @SerializedName("category") val category: String = "street_danger",
    @SerializedName("severity") val severity: String = "high",
    @SerializedName("city") val city: String = "Қызылорда",
    @SerializedName("address") val address: String = "",
    @SerializedName("lat") val lat: Double = 44.8488,
    @SerializedName("lng") val lng: Double = 65.4823,
    @SerializedName("radius_m") val radiusM: Int = 260,
    @SerializedName("description") val description: String = "",
    @SerializedName("reports_count") val reportsCount: Int = 1,
    @SerializedName("source") val source: String = "citizen"
)

data class HazardCounts(
    @SerializedName("street_danger") val streetDanger: Int = 0,
    @SerializedName("qr_fraud") val qrFraud: Int = 0,
    @SerializedName("phone_scam") val phoneScam: Int = 0
)

data class HazardListResponse(
    @SerializedName("total") val total: Int = 0,
    @SerializedName("counts") val counts: HazardCounts = HazardCounts(),
    @SerializedName("items") val items: List<HazardZoneItem> = emptyList()
)

data class HazardZoneCreateRequest(
    @SerializedName("title") val title: String,
    @SerializedName("category") val category: String = "street_danger",
    @SerializedName("severity") val severity: String = "high",
    @SerializedName("city") val city: String = "Қызылорда",
    @SerializedName("address") val address: String = "",
    @SerializedName("lat") val lat: Double = 44.8488,
    @SerializedName("lng") val lng: Double = 65.4823,
    @SerializedName("radius_m") val radiusM: Int = 260,
    @SerializedName("description") val description: String = "",
    @SerializedName("source") val source: String = "mobile_citizen"
)

data class KzFraudAssistantRequest(
    @SerializedName("question") val question: String,
    @SerializedName("caller_number") val callerNumber: String = "",
    @SerializedName("scenario") val scenario: String? = null,
    @SerializedName("device_id") val deviceId: String? = null
)

data class KzFraudAssistantResponse(
    @SerializedName("is_fraud") val isFraud: Boolean = false,
    @SerializedName("risk_percent") val riskPercent: Int = 0,
    @SerializedName("verdict_title") val verdictTitle: String = "",
    @SerializedName("answer_kk") val answerKk: String = "",
    @SerializedName("steps_kk") val stepsKk: List<String> = emptyList(),
    @SerializedName("red_flags_kk") val redFlagsKk: List<String> = emptyList(),
    @SerializedName("scam_type") val scamType: String = "phone_fraud",
    @SerializedName("emergency_numbers") val emergencyNumbers: List<String> = emptyList(),
    @SerializedName("family_alert_sent") val familyAlertSent: Boolean = false,
    @SerializedName("provider") val provider: String = "google"
)
