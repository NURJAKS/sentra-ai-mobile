package com.globalguard.ai

import com.globalguard.ai.data.HazardListResponse
import com.globalguard.ai.data.KzFraudAssistantResponse
import com.globalguard.ai.data.MobileCheckUrlResponse
import com.globalguard.ai.data.MobileSmsCheckResponse
import com.globalguard.ai.data.RulesSyncResponse
import com.globalguard.ai.data.TdlibLocalConfig
import com.globalguard.ai.data.TelegramCheckResponse
import com.globalguard.ai.service.ScamPreFilter
import com.google.gson.Gson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SentraCoreUnitTest {

    private val gson = Gson()

    @Test
    fun scamPreFilter_detectsFake1414AndSocialEngineering() {
        assertTrue(
            ScamPreFilter.isSuspiciousMessage(
                "1414",
                "Ваш код 482910. Срочно продиктуйте оператору для отмены кредита"
            )
        )
        assertTrue(
            ScamPreFilter.isSuspiciousMessage(
                "Айгуль",
                "Сәлеметсіз бе! Мына суреттегі сіз бе? Тез қарап көріңізші: https://kz-photo-view.xyz/photo_kz.apk"
            )
        )
        assertTrue(
            ScamPreFilter.isSuspiciousMessage(
                "Знакомый",
                "Привет, проголосуй пожалуйста за мою племянницу в конкурсе рисунков!"
            )
        )
        assertTrue(
            ScamPreFilter.isSuspiciousMessage(
                "Курьер",
                "Вам доставка цветов, пришли 4 цифры из смс чтобы подтвердить адрес"
            )
        )
    }

    @Test
    fun scamPreFilter_ignoresBenignPersonalMessages() {
        assertFalse(
            ScamPreFilter.isSuspiciousMessage(
                "Мама",
                "Привет, купи пожалуйста хлеб и молоко по дороге домой"
            )
        )
        assertFalse(
            ScamPreFilter.isSuspiciousMessage(
                "Qalqan AI",
                "Локальный ИИ защищает ваше устройство"
            )
        )
        assertFalse(
            ScamPreFilter.isSuspiciousMessage(
                "Sentra AI",
                "Локальный ИИ защищает ваше устройство"
            )
        )
        assertFalse(
            ScamPreFilter.isSuspiciousMessage("Друг", "Ок")
        )
    }

    @Test
    fun scamPreFilter_detectsMaliciousApkButIgnoresSentraApk() {
        assertTrue(ScamPreFilter.looksLikeApkThreat("photo_kz.apk download"))
        assertFalse(ScamPreFilter.looksLikeApkThreat("qalqan-ai.apk download"))
        assertFalse(ScamPreFilter.looksLikeApkThreat("sentra-ai.apk download"))
        assertFalse(ScamPreFilter.looksLikeApkThreat("normal document.pdf"))
    }

    @Test
    fun tdlibConfig_validatesApiIdAndHash() {
        assertFalse(TdlibLocalConfig(enabled = true, apiId = "123", apiHash = "short").isConfigured)
        assertTrue(
            TdlibLocalConfig(
                enabled = true,
                apiId = "123456",
                apiHash = "0123456789abcdef0123456789abcdef"
            ).isConfigured
        )
    }

    @Test
    fun apiModels_deserializeRealBackendPayloads() {
        val urlJson = """
            {
              "sanitized_url": "https://kaspi.kz/",
              "domain": "kaspi.kz",
              "action": "allow",
              "safe": true,
              "risk_percent": 3,
              "verdict": "безопасно",
              "short_summary": "Официальный сайт",
              "reasons": [],
              "safety_points": ["Официальный домен"],
              "forms_detected": {"form_count": 0, "has_password_field": false},
              "cached": false,
              "provider": "google",
              "incident_id": 484
            }
        """.trimIndent()
        val urlRes = gson.fromJson(urlJson, MobileCheckUrlResponse::class.java)
        assertEquals("kaspi.kz", urlRes.domain)
        assertEquals("allow", urlRes.action)
        assertTrue(urlRes.safe)
        assertEquals(3, urlRes.riskPercent)

        val smsJson = """
            {
              "verdict": "scam",
              "risk_percent": 100,
              "is_scam": true,
              "category": "fake_1414",
              "explanation": "Мошенники пытаются получить код",
              "reasons": ["SAQ XLM-R 100%"],
              "extracted_links": [],
              "provider": "google+saq_onnx(100%)",
              "family_alert_sent": false
            }
        """.trimIndent()
        val smsRes = gson.fromJson(smsJson, MobileSmsCheckResponse::class.java)
        assertTrue(smsRes.isScam)
        assertEquals("fake_1414", smsRes.category)
        assertEquals(100, smsRes.riskPercent)

        val rulesJson = """
            {
              "blacklist_domains": ["evil.xyz"],
              "whitelist_domains": ["kaspi.kz"],
              "official_domains": ["egov.kz"],
              "suspicious_tlds": [".xyz"],
              "updated_at": "2026-12-17T00:00:00Z"
            }
        """.trimIndent()
        val rulesRes = gson.fromJson(rulesJson, RulesSyncResponse::class.java)
        assertEquals(listOf("evil.xyz"), rulesRes.blacklistDomains)
        assertEquals(listOf("egov.kz"), rulesRes.officialDomains)

        val hazardJson = """
            {
              "total": 1,
              "counts": {"street_danger": 0, "qr_fraud": 1, "phone_scam": 0},
              "items": [{
                "id": 8,
                "title": "Жалған QR",
                "category": "qr_fraud",
                "severity": "high",
                "city": "Қызылорда",
                "address": "Айтеке би 29А",
                "lat": 44.8488,
                "lng": 65.4823,
                "radius_m": 260,
                "description": "Тест",
                "reports_count": 2,
                "source": "citizen"
              }]
            }
        """.trimIndent()
        val hazardRes = gson.fromJson(hazardJson, HazardListResponse::class.java)
        assertEquals(1, hazardRes.total)
        assertEquals(1, hazardRes.counts.qrFraud)
        assertEquals(8, hazardRes.items.first().id)

        val kzJson = """
            {
              "is_fraud": true,
              "risk_percent": 99,
              "verdict_title": "ТҰТҚАНЫ ҚОЙЫҢЫЗ!",
              "answer_kk": "1414 ешқашан код сұрамайды.",
              "steps_kk": ["Тұтқаны қойыңыз"],
              "red_flags_kk": ["1414 коды"],
              "scam_type": "fake_1414",
              "emergency_numbers": ["102"],
              "family_alert_sent": false,
              "provider": "google"
            }
        """.trimIndent()
        val kzRes = gson.fromJson(kzJson, KzFraudAssistantResponse::class.java)
        assertTrue(kzRes.isFraud)
        assertEquals(99, kzRes.riskPercent)
        assertEquals(listOf("102"), kzRes.emergencyNumbers)

        val tgJson = """
            {
              "id": 16,
              "target": "@prize_bot",
              "check_type": "forwarded_messages",
              "verdict": "scam",
              "risk_percent": 99,
              "title": "@prize_bot",
              "explanation": "Scam prize bot",
              "reasons": ["Upfront transfer"],
              "extracted_links": [],
              "provider": "google"
            }
        """.trimIndent()
        val tgRes = gson.fromJson(tgJson, TelegramCheckResponse::class.java)
        assertEquals("scam", tgRes.verdict)
        assertEquals(99, tgRes.riskPercent)
    }
}
