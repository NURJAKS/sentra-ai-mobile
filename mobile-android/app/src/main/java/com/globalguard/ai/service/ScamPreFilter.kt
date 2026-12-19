package com.globalguard.ai.service

/**
 * Smart Behavioral & Structural On-Device Pre-Filter for SMS, WhatsApp, and Telegram.
 *
 * Catches BOTH overt scams (fake 1414, bank security, .apk, AnyDesk) AND disguised,
 * polite, or heartwarming social-engineering lures (emotional child voting contests,
 * flower/courier 4-digit SMS codes, wedding invite .apk, hacked-friend loans to 3rd-party cards).
 *
 * Privacy-by-Design: Normal personal chats without structural fraud signals never leave the device.
 */
object ScamPreFilter {

    private val directHighSignalTriggers = listOf(
        // Malware & Remote Access Trojans
        ".apk", "anydesk", "rustdesk", "teamviewer", "quicksupport",
        // Free phishing hosting & shorteners
        "netlify.app", "vercel.app", "bit.ly", "clck.ru", "tinyurl.com", "t.me/+",
        // Overt 1414 / Bank Security social engineering (RU)
        "служба безопасности", "безопасный счет", "безопасный счёт",
        "продиктуйте", "назовите код", "сообщите код", "код из смс",
        "одобрен кредит", "заявка на кредит", "подана заявка", "отмены операции",
        "заблокирована карта", "срочно переведите", "перезвоните по номеру",
        "выиграли", "получите выплату", "призовой фонд",
        // Overt 1414 / Bank / WhatsApp lures (KK)
        "қауіпсіз шот", "қауіпсіздік қызметі", "кодты айтыңыз", "кодты хабарлаңыз",
        "несие өтінімі", "несие рәсімделді", "суреттегі сіз бе", "мына суреттегі",
        "қосымшаны орнатыңыз", "шұғыл аударыңыз", "болдырмау үшін",
        // Disguised / Polite / Heartwarming Lures (RU + KK)
        "проголосуй", "проголосовать", "дауыс бер", "дауыс жинап",
        "за мою племянницу", "за племянницу", "за дочку", "не хватает голосов",
        "конкурс рисунков", "би байқауы", "байқауына дауыс",
        "букет цветов", "доставка цветов", "гүл жеткізу", "курьер не может",
        "приглашение на той", "тойға шақыру", "ашықхат", "мына тізімде", "в этом списке",
        "выручи до вечера", "до зарплаты выручи", "карта сломалась", "на другую карту",
        "на карту жены", "на карту друга", "қарызға бере тұр", "басқа картаға аудар"
    )

    private val codeDigitWords = listOf(
        "4 цифры", "6 цифр", "четыре цифры", "шесть цифр", "цифры из смс",
        "код подтверждения", "sms-код", "смс-код", "смс код", "одноразовый код",
        "төрт сан", "алты сан", "құпия код", "растау коды", "код келді"
    )

    private val requestVerbs = listOf(
        "пришли", "назови", "скажи", "отправь", "продиктуй", "введи", "скинь", "перешли",
        "жібер", "айт", "жазып жібер", "тер", "енгіз"
    )

    private val brandOrGovKeywords = listOf(
        "1414", "egov", "егов", "эцп", "эцқ", "цон", "хқко", "налогов", "мемлекеттік",
        "kaspi", "каспи", "halyk", "халык", "халық", "нацбанк", "ұлттық банк",
        "freedom", "forte", "jusan", "банк", "казпочт", "қазпошта", "wildberries", "ozon"
    )

    private val actionOrUrgencyKeywords = listOf(
        "код", "sms", "смс", "cvv", "иин", "жсн", "кредит", "несие", "ссылк", "сілтеме",
        "перевед", "аудар", "бұғаттал", "заблок", "срочно", "шұғыл",
        "отмен", "подтверд", "растау", "выплат", "төлем", "атыңызға", "заявк", "өтінім", "штраф", "айыппұл"
    )

    private val cardRegex = Regex("\\b(?:\\d{4}[\\s-]?){3}\\d{4}\\b")
    private val ibanRegex = Regex("\\bkz[a-z0-9]{18}\\b", RegexOption.IGNORE_CASE)
    private val suspiciousBareDomainRegex = Regex(
        "\\b[a-z0-9][a-z0-9-]{2,}\\.(?:xyz|top|site|click|shop|online|club|icu|work|vip|loan|buzz|cc|pw)\\b",
        RegexOption.IGNORE_CASE
    )
    private val moneyTransferRegex = Regex(
        "(?:\\d[\\d\\s]{2,}\\s*(?:тг|тенге|теңге|₸|тыс|мың|руб|usdt|\\$)).*(?:скин|перевед|выруч|заним|долг|қарыз|аудар|карт|номер)",
        RegexOption.IGNORE_CASE
    )
    private val transferThenMoneyRegex = Regex(
        "(?:скин|перевед|выруч|заним|долг|қарыз|аудар).*(?:\\d[\\d\\s]{2,}\\s*(?:тг|тенге|теңге|₸|тыс|мың|руб|usdt|\\$))",
        RegexOption.IGNORE_CASE
    )

    fun looksLikeApkThreat(combinedLower: String): Boolean {
        if (!combinedLower.contains(".apk")) return false
        return !combinedLower.contains("qalqan-ai.apk") &&
            !combinedLower.contains("qalqan") &&
            !combinedLower.contains("sentra-ai.apk") &&
            !combinedLower.contains("globalguard")
    }

    fun isSuspiciousMessage(sender: String, body: String): Boolean {
        val cleanBody = body.trim()
        if (cleanBody.length < 10) return false
        val low = "$sender $cleanBody".lowercase()

        // Never scan Qalqan AI's own notifications/overlays
        if (low.contains("qalqan ai") || low.contains("sentra ai") || low.contains("локальный ии") || low.contains("алаяқтық / scam")) {
            return false
        }

        // 1. Direct high-signal scam, malware, or disguised social-engineering lures
        if (directHighSignalTriggers.any { low.contains(it) }) return true

        // 2. Request for SMS digits / OTP code in ANY polite/neutral context (e.g. flower courier / voting)
        if (codeDigitWords.any { low.contains(it) } && requestVerbs.any { low.contains(it) }) return true

        // 3. Explicit URL or suspicious bare TLD domain (except benign official links alone)
        if (low.contains("http://") || low.contains("https://") || suspiciousBareDomainRegex.containsMatchIn(low)) {
            val isOnlyOfficial = (low.contains("https://kaspi.kz") || low.contains("https://egov.kz") || low.contains("https://bankffin.kz") || low.contains("https://academy-gp.kz")) &&
                !actionOrUrgencyKeywords.any { low.contains(it) }
            if (!isOnlyOfficial) return true
        }

        // 4. Financial identifiers: 16-digit dropper card, KZ IBAN, or urgent money transfer request
        if (cardRegex.containsMatchIn(cleanBody) || ibanRegex.containsMatchIn(cleanBody)) return true
        if (moneyTransferRegex.containsMatchIn(low) || transferThenMoneyRegex.containsMatchIn(low)) return true

        // 5. Bank / 1414 / eGov / Delivery brand paired with urgency, code, or action pressure
        val hasBrand = brandOrGovKeywords.any { low.contains(it) }
        val hasAction = actionOrUrgencyKeywords.any { low.contains(it) }
        return hasBrand && hasAction
    }
}
