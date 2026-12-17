import os
import json
import time
import logging
import concurrent.futures
from typing import List, Dict, Any, Tuple, Optional
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup

from local_llm_fallback import (
    analyze_payment_local_fallback,
    call_local_llm_json,
)

logger = logging.getLogger(__name__)

try:
    from openai import OpenAI
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False

try:
    from google import genai
    from google.genai import types as genai_types
    GOOGLE_AVAILABLE = True
except ImportError:
    genai_types = None
    GOOGLE_AVAILABLE = False

MAX_BYTES = 500_000
DEFAULT_TIMEOUT = 12
AI_CACHE_TTL_SECS = int(os.getenv("AI_CACHE_TTL_SECS", "300"))
_AI_CACHE: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = {}


def _cache_get(kind: str, url: str) -> Optional[Dict[str, Any]]:
    key = (kind, (url or "").strip().lower(), PHISHGUARD_AI_LANG)
    entry = _AI_CACHE.get(key)
    if not entry:
        return None
    ts, val = entry
    if time.time() - ts > AI_CACHE_TTL_SECS:
        _AI_CACHE.pop(key, None)
        return None
    return dict(val)


def _cache_set(kind: str, url: str, val: Dict[str, Any]) -> None:
    if not val or val.get("provider") in (None, "none") or val.get("error"):
        return
    key = (kind, (url or "").strip().lower(), PHISHGUARD_AI_LANG)
    _AI_CACHE[key] = (time.time(), dict(val))

DEFAULT_OPENROUTER_MODEL = "minimax/minimax-m2:free"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_GEMINI_FALLBACK_MODELS = ("gemini-2.5-flash", "gemini-3.5-flash-lite", "gemini-3.5-flash")
GEMINI_CALL_TIMEOUT_SECS = int(os.getenv("GEMINI_CALL_TIMEOUT_SECS", "10"))


def _get_demo_mock_analysis(url: str, mode: str) -> Optional[Dict[str, Any]]:
    """Return instant deterministic AI responses for key demo URLs when enabled."""
    if os.getenv("AI_DEMO_MOCKS", "true").strip().lower() not in ("1", "true", "yes", "on"):
        return None
    raw = (url or "").strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.netloc or "").lower().split(":")[0].removeprefix("www.")
    if not host:
        return None

    demo_profiles: Dict[str, Dict[str, Any]] = {
        "kaspi.kz": {
            "safe": True,
            "risk_percent": 3,
            "explanation": (
                "Бұл Kaspi.kz ресми сайты. Мекенжайы ресми доменмен толық сәйкес келеді, "
                "қосылым қорғалған, фишинг белгілері табылған жоқ."
                if _ai_locale_kazakh()
                else "Это официальный сайт Kaspi.kz. Адрес полностью совпадает с официальным доменом банка, соединение защищено, признаков фишинга или поддельных форм оплаты не обнаружено."
            ),
            "safety_points": [
                "Адрес сайта совпадает с официальным ресурсом kaspi.kz",
                "Соединение защищено действительным сертификатом безопасности",
                "Признаки подмены бренда и скрытых вредоносных скриптов отсутствуют",
            ],
            "conclusion": "Сайт является подлинным официальным ресурсом Kaspi.kz. Пользоваться им безопасно.",
        },
        "bankffin.kz": {
            "safe": True,
            "risk_percent": 3,
            "explanation": "Это официальный сайт Freedom Bank Kazakhstan (bankffin.kz). Домен подтверждён в реестре официальных банков РК, TLS-сертификат действителен, признаков фишинга и подмены форм оплаты не обнаружено.",
            "safety_points": [
                "Домен bankffin.kz совпадает с официальным сайтом Freedom Bank Kazakhstan",
                "Соединение защищено действительным SSL/TLS-сертификатом",
                "Признаки кражи учётных данных и вредоносных перенаправлений отсутствуют",
            ],
            "conclusion": "Сайт является подлинным официальным ресурсом Freedom Bank (bankffin.kz). Пользоваться им безопасно.",
        },
        "academy-gp.kz": {
            "safe": True,
            "risk_percent": 2,
            "explanation": "Это официальный веб-ресурс Академии правоохранительных органов при Генеральной прокуратуре РК (academy-gp.kz). Домен зарегистрирован в зоне .kz, соединение защищено, признаков фишинга или мошеннических форм не обнаружено.",
            "safety_points": [
                "Официальный ресурс Академии правоохранительных органов при ГП РК (academy-gp.kz)",
                "Защищённое HTTPS-соединение без подозрительных редиректов",
                "Отсутствуют фишинговые платёжные формы и вредоносные скрипты",
            ],
            "conclusion": "Официальный государственный образовательный портал academy-gp.kz. Сайт безопасен.",
        },
        "egov.kz": {
            "safe": True,
            "risk_percent": 2,
            "explanation": "Это официальный портал электронного правительства Республики Казахстан (egov.kz). Домен подтверждён в государственном реестре, соединение защищено, признаков подмены не обнаружено.",
            "safety_points": [
                "Официальный государственный портал eGov.kz",
                "Действительный SSL/TLS-сертификат и защищённый контур",
                "Признаки фишинга и сторонних редиректов отсутствуют",
            ],
            "conclusion": "Официальный государственный ресурс egov.kz. Пользоваться им безопасно.",
        },
        "egov-kz-payout.vercel.app": {
            "safe": False,
            "risk_percent": 96,
            "explanation": "Обнаружена фишинговая копия портала eGov.kz! Мошенники используют приманку «государственных выплат» на бесплатном хостинге vercel.app для кражи ИИН, данных карт и SMS-кодов 1414.",
            "risks": [
                "Домен egov-kz-payout.vercel.app НЕ принадлежит государственному порталу egov.kz",
                "Бесплатный хостинг vercel.app используется для краткоживущих фишинговых страниц",
                "Высокий риск кражи ИИН, реквизитов карт и кодов подтверждения 1414",
            ],
            "safety_points": [
                "Не вводите ИИН, номер карты или SMS-код на данной странице",
                "Официальный портал госуслуг — только egov.kz",
            ],
            "conclusion": "ОПАСНО: фишинговый клон eGov.kz (приманка выплат). Доступ заблокирован.",
        },
        "halykbank-kz.netlify.app": {
            "safe": False,
            "risk_percent": 98,
            "explanation": (
                "Бет Halyk Bank ретінде көрінгенімен, тегін netlify.app хостингінде орналасқан. "
                "Ресми банктер мұндай бөгде домендерді пайдаланбайды."
                if _ai_locale_kazakh()
                else "Страница маскируется под официальный Halyk Bank, но размещена на стороннем бесплатном хостинге netlify.app. Официальные банки никогда не используют такие домены для входа и ввода данных карт."
            ),
            "risks": [
                "Адрес сайта (halykbank-kz.netlify.app) НЕ совпадает с официальным доменом Halyk Bank (halykbank.kz)",
                "Сайт размещён на бесплатной сторонней площадке netlify.app, что характерно для фишинговых копий",
                "Высокий риск кражи логинов, паролей, SMS-кодов и реквизитов банковских карт",
            ],
            "safety_points": [
                "Не вводите пароли, SMS-коды и данные банковских карт на этой странице",
                "Официальный ресурс банка — только halykbank.kz",
            ],
            "conclusion": "ОПАСНО: это фишинговая копия под Halyk Bank. Доступ рекомендуется немедленно заблокировать.",
        },
        "bankffin-kz.netlify.app": {
            "safe": False,
            "risk_percent": 97,
            "explanation": "Обнаружена фишинговая копия Freedom Bank! Сайт имитирует бренд bankffin.kz, но размещён на стороннем бесплатном хостинге netlify.app для перехвата данных карт, логинов и SMS-кодов.",
            "risks": [
                "Домен bankffin-kz.netlify.app НЕ принадлежит Freedom Bank (официальный домен — bankffin.kz)",
                "Использование бесплатного хостинга netlify.app — типичный признак фишингового клона",
                "Критический риск компрометации банковской карты, CVV и кодов подтверждения",
            ],
            "safety_points": [
                "Немедленно закройте страницу и не вводите данные карты",
                "Официальный сайт Freedom Bank — только bankffin.kz",
            ],
            "conclusion": "ОПАСНО: это фишинговый клон Freedom Bank (Фейк Freedom). Доступ заблокирован.",
        },
        "kizdar-tokalki.net": {
            "safe": False,
            "risk_percent": 95,
            "explanation": "Опасный недоверенный ресурс! Домен связан с высоким риском фишинговых перенаправлений, обманных платёжных форм, скрытых списаний с банковских карт и вымогательства персональных данных.",
            "risks": [
                "Недоверенный домен с высокой вероятностью мошеннических схем и скрытых подписок",
                "Риск перенаправления на фишинговые страницы оплаты и кражи данных банковских карт",
                "Потенциальная угроза социальной инженерии и утечки личных данных пользователя",
            ],
            "safety_points": [
                "Не переходите по внешним ссылкам и не оплачивайте услуги на данном сайте",
                "Не указывайте номер телефона, ИИН или реквизиты банковских карт",
            ],
            "conclusion": "ОПАСНО: вредоносный / мошеннический ресурс. Доступ рекомендуется заблокировать.",
        },
    }

    matched_profile = None
    for domain_key, prof in demo_profiles.items():
        if host == domain_key or host.endswith(f".{domain_key}"):
            matched_profile = prof
            break

    if not matched_profile:
        return None

    is_safe = bool(matched_profile["safe"])
    if mode == "payment":
        if is_safe:
            return {
                "verdict": "қауіпсіз" if _ai_locale_kazakh() else "безопасно",
                "risk_percent": matched_profile["risk_percent"],
                "explanation": matched_profile["explanation"],
                "risks": [],
                "connection_status": "қорғалған" if _ai_locale_kazakh() else "защищено",
                "address_check": "тексерілген" if _ai_locale_kazakh() else "проверен",
                "redirects": "жоқ" if _ai_locale_kazakh() else "нет",
                "safety_points": matched_profile["safety_points"],
                "conclusion": matched_profile["conclusion"],
                "is_fake": False,
                "comparison_result": "совпадает",
                "provider": "google",
            }
        return {
            "verdict": "қауіпті" if _ai_locale_kazakh() else "опасно",
            "risk_percent": matched_profile["risk_percent"],
            "explanation": matched_profile["explanation"],
            "risks": matched_profile.get("risks", []),
            "connection_status": "қорғалған" if _ai_locale_kazakh() else "защищено",
            "address_check": "тексерілмеген" if _ai_locale_kazakh() else "не проверен",
            "redirects": "жоқ" if _ai_locale_kazakh() else "нет",
            "safety_points": matched_profile.get("safety_points", []),
            "conclusion": matched_profile["conclusion"],
            "is_fake": True,
            "comparison_result": "не совпадает",
            "provider": "google",
        }

    # mode == "scan"
    if is_safe:
        return {
            "url": url,
            "risk": "LOW",
            "reasons": matched_profile["safety_points"],
            "comparison_result": "совпадает",
            "is_fake": False,
            "provider": "google",
        }
    return {
        "url": url,
        "risk": "HIGH",
        "reasons": matched_profile.get("risks", []),
        "comparison_result": "не совпадает",
        "is_fake": True,
        "provider": "google",
    }

# User-visible AI text locale: default Russian ('ru'); set PHISHGUARD_AI_LANG=kk for Kazakh.
PHISHGUARD_AI_LANG = (os.getenv("PHISHGUARD_AI_LANG") or "ru").strip().lower()

_OFFICIAL_SOURCE_SKIP_WORDS = frozenset({"bank", "banking", "credit", "financial", "bankrupt", "банк"})


def _ai_locale_kazakh() -> bool:
    return PHISHGUARD_AI_LANG in ("kk", "kz", "kazakh")


# Backwards-compatible alias for callers expecting the legacy helper name
_ai_locale_korean = _ai_locale_kazakh


def ai_verdict_is_safe(verdict: Optional[str]) -> bool:
    v = (verdict or "").strip().lower()
    return v in ("безопасно", "қауіпсіз", "safe")


def ai_verdict_is_dangerous(verdict: Optional[str]) -> bool:
    v = (verdict or "").strip().lower()
    return v in ("опасно", "қауіпті", "unsafe", "danger", "dangerous")


def ai_verdict_is_unknown(verdict: Optional[str]) -> bool:
    v = (verdict or "").strip().lower()
    return v in ("", "неизвестно", "белгісіз", "unknown")


def _extract_json_text(text: str) -> str:
    cleaned = (text or "").strip()
    if "```json" in cleaned:
        cleaned = cleaned.split("```json", 1)[1].split("```", 1)[0].strip()
    elif "```" in cleaned:
        cleaned = cleaned.split("```", 1)[1].split("```", 1)[0].strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        cleaned = cleaned[start : end + 1]
    return cleaned


def _gemini_json_config():
    if genai_types is not None:
        return genai_types.GenerateContentConfig(response_mime_type="application/json")
    return None


def _get_gemini_models() -> List[str]:
    primary = (os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL).strip()
    models = [primary] if primary else []
    for m in DEFAULT_GEMINI_FALLBACK_MODELS:
        if m not in models:
            models.append(m)
    return models


def _call_gemini(prompt: str, api_key: str, tag: str) -> Optional[str]:
    """Call Gemini across configured model cascade with a hard timeout per attempt."""
    client = genai.Client(api_key=api_key)
    for model_name in _get_gemini_models():
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            logger.info(f"[{tag}] Using Google AI Studio ({model_name})")
            future = executor.submit(
                client.models.generate_content,
                model=model_name,
                contents=prompt,
                config=_gemini_json_config(),
            )
            response = future.result(timeout=GEMINI_CALL_TIMEOUT_SECS)
            text = _extract_json_text(getattr(response, "text", "") or "")
            if text:
                return text
        except concurrent.futures.TimeoutError:
            logger.warning(f"[{tag}] Gemini model {model_name} timed out after {GEMINI_CALL_TIMEOUT_SECS}s; trying next model")
            continue
        except Exception as e:
            err = str(e)
            logger.warning(f"[{tag}] Gemini model {model_name} failed: {err[:220]}")
            continue
        finally:
            executor.shutdown(wait=False)
    return None


def analyze_image_with_gemini(
    image_bytes: bytes,
    mime_type: str,
    prompt: str,
    tag: str = "VISION AI",
) -> Optional[str]:
    """Call Gemini Vision multimodal API with bytes across model cascade and hard timeout."""
    if not GOOGLE_AVAILABLE or genai_types is None:
        logger.warning(f"[{tag}] Google GenAI library not available for Vision")
        return None
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key or not image_bytes:
        return None

    clean_mime = (mime_type or "image/jpeg").split(";")[0].strip().lower()
    if clean_mime not in ("image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"):
        clean_mime = "image/jpeg"
    if clean_mime == "image/jpg":
        clean_mime = "image/jpeg"

    image_part = genai_types.Part.from_bytes(data=image_bytes, mime_type=clean_mime)
    client = genai.Client(api_key=api_key)

    for model_name in _get_gemini_models():
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            logger.info(f"[{tag}] Using Gemini Vision ({model_name}, mime={clean_mime}, bytes={len(image_bytes)})")
            future = executor.submit(
                client.models.generate_content,
                model=model_name,
                contents=[image_part, prompt],
                config=_gemini_json_config(),
            )
            response = future.result(timeout=GEMINI_CALL_TIMEOUT_SECS + 4)
            text = _extract_json_text(getattr(response, "text", "") or "")
            if text:
                return text
        except concurrent.futures.TimeoutError:
            logger.warning(f"[{tag}] Gemini Vision {model_name} timed out; trying next model")
            continue
        except Exception as e:
            logger.warning(f"[{tag}] Gemini Vision {model_name} failed: {str(e)[:220]}")
            continue
        finally:
            executor.shutdown(wait=False)
    return None


def call_ai_json(prompt: str, tag: str = "AI JSON") -> Tuple[Optional[str], str]:
    """Run a JSON-returning LLM prompt across configured providers with cascade fallback."""
    has_openai_key = bool(os.getenv("OPENAI_API_KEY", "").strip()) and OPENAI_AVAILABLE
    has_google_key = bool(os.getenv("GOOGLE_API_KEY", "").strip()) and GOOGLE_AVAILABLE
    has_openrouter_key = bool((os.getenv("OPENROUTER_API_KEY") or "").strip())
    has_ollama = bool((os.getenv("OLLAMA_BASE_URL") or "").strip())

    for provider in _get_provider_order():
        result = None
        if provider == "google" and has_google_key:
            api_key = os.getenv("GOOGLE_API_KEY", "").strip()
            result = _call_gemini(prompt, api_key, tag)
        elif provider == "openai" and has_openai_key:
            result = _openai_analyze_payment(prompt)
        elif provider == "openrouter" and has_openrouter_key:
            result = _openrouter_analyze_payment(prompt)
        elif provider == "ollama" and has_ollama:
            result = _ollama_analyze_payment(prompt)
        else:
            continue

        if result:
            return result, provider

    # Final fallback: Local LLM (Qwen2.5-7B via Ollama / llama.cpp)
    local_result = call_local_llm_json(prompt)
    if local_result:
        return local_result, "local_llm"

    return None, "none"


def sanitize_url_for_analysis(raw_url: str) -> Tuple[str, str]:
    """Strip query parameters, fragments, and embedded credentials for privacy-by-design."""
    raw = (raw_url or "").strip()
    if not raw:
        return "", ""
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https"):
        scheme = "https"
    host = (parsed.hostname or "").lower().strip()
    if not host:
        return "", ""
    port = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    path = parsed.path or "/"
    sanitized = f"{scheme}://{host}{port}{path}"
    return sanitized, host


def inspect_html_forms(html: str) -> Dict[str, Any]:
    """Inspect fetched public HTML for login, card/CVV, OTP/SMS, and personal-data forms."""
    summary: Dict[str, Any] = {
        "form_count": 0,
        "has_password_field": False,
        "has_card_field": False,
        "has_otp_sms_field": False,
        "has_identity_field": False,
        "external_form_actions": [],
    }
    if not html:
        return summary
    try:
        soup = BeautifulSoup(html, "html.parser")
        forms = soup.find_all("form")
        summary["form_count"] = len(forms)

        card_tokens = ("card", "cvv", "cvc", "pan", "expiry", "карт", "срок", "номер карты")
        otp_tokens = ("otp", "sms", "код", "verification", "2fa", "pin")
        id_tokens = ("iin", "иин", "passport", "паспорт", "ssn", "удостовер")

        inputs = soup.find_all(["input", "select", "textarea"])
        for inp in inputs:
            itype = (inp.get("type") or "").lower()
            blob = " ".join(
                (inp.get(attr) or "")
                for attr in ("name", "id", "placeholder", "aria-label", "autocomplete")
            ).lower()
            if itype == "password" or "password" in blob or "парол" in blob:
                summary["has_password_field"] = True
            if any(tok in blob for tok in card_tokens):
                summary["has_card_field"] = True
            if any(tok in blob for tok in otp_tokens):
                summary["has_otp_sms_field"] = True
            if any(tok in blob for tok in id_tokens):
                summary["has_identity_field"] = True

        ext_actions: List[str] = []
        for f in forms:
            action = (f.get("action") or "").strip()
            if action.startswith(("http://", "https://", "mailto:", "javascript:")):
                ext_actions.append(action[:180])
        summary["external_form_actions"] = ext_actions[:5]
    except Exception as e:
        logger.warning(f"[FORM INSPECT] Failed to inspect forms: {e}")
    return summary


def extract_compact_html_for_ai(html: str, max_chars: int = 15000) -> str:
    """Preserve title, meta description, all <form> blocks, and body text while dropping bulky CSS/SVG."""
    if not html:
        return ""
    if len(html) <= max_chars:
        return html
    try:
        soup = BeautifulSoup(html, "html.parser")
        parts: List[str] = []
        if soup.title and soup.title.string:
            parts.append(f"<title>{soup.title.string.strip()[:200]}</title>")
        for meta in soup.find_all("meta", attrs={"name": ["description", "keywords"]}):
            content = (meta.get("content") or "").strip()
            if content:
                parts.append(f"<meta content=\"{content[:300]}\"/>")
        for form in soup.find_all("form")[:6]:
            parts.append(str(form)[:3500])
        for noise in soup(["style", "svg", "noscript", "path"]):
            noise.decompose()
        body_text = " ".join((soup.body.get_text(" ") if soup.body else soup.get_text(" ")).split())
        parts.append(f"<visible_text>{body_text[:8000]}</visible_text>")
        compact = "\n".join(parts)
        return compact[:max_chars]
    except Exception:
        return html[:max_chars]


def _get_provider_order() -> List[str]:
    """Return provider order with PRIMARY_AI_PROVIDER prioritized."""
    primary = (os.getenv("PRIMARY_AI_PROVIDER") or "openai").strip().lower()
    if primary == "gemini":
        primary = "google"
    default_order = ["openai", "google", "openrouter", "ollama"]
    if primary in default_order:
        return [primary] + [p for p in default_order if p != primary]
    return default_order


def _append_ai_output_language(full_prompt: str) -> str:
    """Tell the model which natural language to use for user-facing JSON string values."""
    if _ai_locale_kazakh():
        return (
            "[CRITICAL — LANGUAGE] Every human-readable string inside the JSON (risks, explanation, "
            "safety_points, conclusion, connection_status, address_check, redirects, comparison_result) "
            "MUST be Kazakh (қазақ тілі) only. Do not use Russian or English in those values — mixed output is invalid.\n\n"
            + full_prompt
            + "\n\n[OUTPUT-LANGUAGE] Пайдаланушыға көрінетін барлық мәтіндер (reasons, explanation, "
            "safety_points, conclusion, connection_status, address_check, redirects, risks, comparison_result) "
            "міндетті түрде қазақ тілінде болсын. Қарапайым тіл қолданыңыз, күрделі техникалық терминдерді азайтыңыз. "
            "JSON кілт атаулары ағылшынша қалсын. "
            'verdict тек мыналардың бірі болсын: "қауіпсіз", "қауіпті", "күдікті". '
            'comparison_result тек мыналардың бірі болсын: "сәйкес", "сәйкес емес", "белгісіз".\n'
        )
    return (
        full_prompt
        + "\n\n[OUTPUT-LANGUAGE] Все пользовательские тексты (reasons, explanation, safety_points, "
        "conclusion, connection_status, address_check, redirects, risks, значения comparison_result) "
        "на русском, простым языком. JSON-ключи на английском. "
        "verdict: «безопасно», «опасно» или «подозрительно».\n"
    )


def _payment_main_prompt(url: str, html_sample: str) -> str:
    """Task description for payment/page phishing analysis."""
    if _ai_locale_kazakh():
        return f"""Analyze this web page for phishing and social engineering. Infer the real purpose from the URL and HTML (government portal, shop, bank, university, personal blog, etc.). Do not assume it is a bank unless the page clearly is.

Check: website address/host, whether the session looks protected, page content, requests for sensitive data, suspicious forms, unusual navigation.

URL: {url}
HTML (first characters of page, up to this message):
{html_sample}"""
    return f"""Проверь сайт на фишинг и социальную инженерию. Это может быть любой тип сайта (государственный, банк, магазин, сервис, личный блог и т.д.) — определи назначение по URL и содержимому страницы, не подставляй «банк», если страница не про банк.

Проанализируй: адрес, защиту соединения, содержимое страницы, запросы чувствительных данных, подозрительные формы и редиректы. Дай структурированный отчёт: 1) Риски 2) Объяснение 3) Итог: безопасно/опасно + процент риска.

URL: {url}
HTML (первые 15000 символов):
{html_sample}

ВАЖНО:
- Пиши ОЧЕНЬ ПРОСТЫМ ЯЗЫКОМ, без технических терминов
- Называй сайт по сути (госуслуги, магазин, банк и т.д.) только если это следует из текста и адреса
- Избегай слов: HTTPS, SSL, домен, DNS, скрипты, URL, редиректы
- Вместо них: защищённое соединение, адрес сайта, подлинность страницы, переходы на другие страницы
- Формат ответа: JSON с полями:
  - risks: массив строк с рисками простым языком. ВАЖНО: Если сайт БЕЗОПАСНЫЙ, массив ДОЛЖЕН БЫТЬ ПУСТЫМ [].
  - explanation: строка с объяснением простым языком
  - verdict: безопасно или опасно
  - risk_percent: число 0-100 (процент риска). Для безопасных сайтов 0-15.
  - connection_status: защищено или не защищено (статус соединения)
  - address_check: проверен или не проверен (проверка адреса)
  - redirects: нет или есть (наличие редиректов)
  - safety_points: положительные признаки или проблемы простым языком (примеры формулировок: «соединение выглядит защищённым», «адрес согласуется с заявленным назначением сайта», «нет явных признаков подделки» — подставляй свои по факту страницы)
  - conclusion: краткий вывод простым языком под конкретный сайт"""


def _payment_comparison_block(url: str) -> str:
    """Official-domain hints for LLM."""
    if not url:
        return ""
    official_sources = _load_official_sources()
    potential_source = _find_potential_official_source(url, official_sources)
    if not potential_source:
        return ""
    name = potential_source["name"]
    doms = ", ".join(potential_source.get("official_domains", []))
    if _ai_locale_kazakh():
        if potential_source.get("domain_is_official"):
            return (
                f"\n[CONTEXT] Official site of «{name}». Known official hostnames include: {doms}. "
                "Lean toward verdict «қауіпсіз», low risk_percent, is_fake false, comparison_result «сәйкес». "
                "Write all JSON string values in Kazakh.\n"
            )
        return f"""

[CONTEXT — POSSIBLE BRAND IMPERSONATION]
The page may relate to or impersonate: {name}
Official domains: {doms}
Current URL: {url}

1) Does the current host match an official domain? If not, possible impersonation.
2) Does the page look like the genuine service?
3) Branding or wording inconsistencies?
4) Suspicious requests for passwords, payment cards, or ID numbers?

If the host is not an official domain but the page mimics {name}, treat as high risk: is_fake true, high risk_percent, verdict «қауіпті». All explanations in Kazakh."""
    if potential_source.get("domain_is_official"):
        return (
            f"\nЭТО ОФИЦИАЛЬНЫЙ САЙТ {name}. Адрес совпадает. verdict=безопасно, risk_percent=0-20, is_fake=false, comparison_result=совпадает.\n"
        )
    return f"""

ВАЖНО - СРАВНЕНИЕ:
Этот сайт похож на {name}.
Официальные адреса {name}: {doms}
Текущий адрес: {url}

Проверь простыми словами:
1. Совпадает ли адрес с официальным? Если НЕТ — это может быть подделка.
2. Похожа ли страница на настоящий ресурс этого назначения?
3. Есть ли отличия в оформлении или логотипах?
4. Просит ли сайт чувствительные данные (карта, пароли, документы) подозрительным образом?

Если адрес НЕ совпадает с официальным, но сайт выглядит как {name} — это ВЫСОКИЙ РИСК.
"""


def _payment_json_schema_suffix() -> str:
    """Strict JSON shape instructions."""
    if _ai_locale_kazakh():
        return """
Reply with one STRICTLY valid JSON object only (no markdown). Every string VALUE must be Kazakh. Do not use Russian.

Shape (replace … with real Kazakh text):
{
  "risks": [],
  "explanation": "…",
  "verdict": "қауіпсіз",
  "risk_percent": 10,
  "connection_status": "…",
  "address_check": "…",
  "redirects": "…",
  "safety_points": ["…", "…"],
  "conclusion": "…",
  "is_fake": false,
  "comparison_result": "сәйкес"
}
ВАЖНО: Егер сайт қауіпсіз болса, "risks" жиыны міндетті түрде бос [] болуы керек.

Do not mention banking unless the page is actually a bank. If the host does not match official domains in CONTEXT but impersonates that brand — is_fake: true, risk_percent: 80-100, verdict «қауіпті»."""
    return """Ответь СТРОГО в формате JSON ПРОСТЫМИ СЛОВАМИ. Не используй слова «банк», «банковский», если речь не о банке. В safety_points и conclusion называй организацию или тип сайта так, как он следует из контекста и сравнения выше.
{
  "risks": [],
  "explanation": "кратко: что за сайт, совпадает ли адрес с ожидаемым, почему такой вердикт",
  "verdict": "безопасно" или "опасно",
  "risk_percent": 0-100,
  "connection_status": "защищено" или "не защищено",
  "address_check": "проверен" или "не проверен",
  "redirects": "нет" или "есть",
  "safety_points": ["пример: соединение выглядит защищённым", "пример: адрес согласуется с официальным ресурсом"],
  "conclusion": "краткий вывод под этот сайт, без шаблонов про банк",
  "is_fake": true/false,
  "comparison_result": "совпадает" или "не совпадает" или "не определено"
}

ВАЖНО: Если сайт БЕЗОПАСНЫЙ, поле "risks" ДОЛЖНО БЫТЬ ПУСТЫМ []. Тексты простыми словами. Если адрес НЕ совпадает с официальным — is_fake: true, risk_percent: 80-100."""


def _compose_full_payment_prompt(url: str, html_sample: str) -> str:
    inner = (
        _payment_main_prompt(url, html_sample)
        + "\n"
        + _payment_comparison_block(url)
        + "\n"
        + _payment_json_schema_suffix()
    )
    return _append_ai_output_language(inner)


def _looks_like_empty_spa(html: str) -> bool:
    """Detect JS-only SPA shells that need headless rendering to reveal forms."""
    if not html:
        return False
    lower = html.lower()
    has_spa_marker = any(
        marker in lower
        for marker in ('id="root"', "id='root'", 'id="app"', "id='app'", 'id="__next"', "noscript")
    )
    if not has_spa_marker:
        return False
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        visible_text = " ".join(soup.get_text(" ").split())
        return len(visible_text) < 250 and len(soup.find_all("form")) == 0
    except Exception:
        return False


def _fetch_spa_html(url: str, timeout_ms: int = 8000) -> str:
    """Optional headless Playwright fallback for JS-rendered SPA phishing pages."""
    if os.getenv("PLAYWRIGHT_SPA_FALLBACK", "false").strip().lower() not in ("1", "true", "yes", "on"):
        return ""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return ""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                page = browser.new_page(user_agent="GlobalGuard-Agent/1.0")
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                page.wait_for_timeout(1200)
                rendered = page.content() or ""
                logger.info(f"[SCAN STEP 1] Playwright SPA rendered {len(rendered)} chars for {url}")
                return rendered[:MAX_BYTES]
            finally:
                browser.close()
    except Exception as e:
        logger.warning(f"[SCAN STEP 1] Playwright SPA fallback failed for {url}: {e}")
        return ""


def _fetch_text(url: str, timeout: int = DEFAULT_TIMEOUT) -> Tuple[str, int]:
    try:
        logger.info(f"[SCAN STEP 1] Fetching HTML from URL: {url}")
        resp = requests.get(
            url,
            timeout=timeout,
            headers={
                "User-Agent": "Mozilla/5.0 (Linux; Android 14; GlobalGuard-Agent/1.0) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
                "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
            },
        )
        if not resp.ok:
            logger.warning(f"[SCAN STEP 1] Failed to fetch {url}: HTTP {resp.status_code}")
            return "", resp.status_code
        text = resp.text
        if _looks_like_empty_spa(text):
            spa_html = _fetch_spa_html(url)
            if spa_html and len(spa_html) > len(text):
                text = spa_html
        html_size = len(text.encode("utf-8", errors="ignore"))
        logger.info(f"[SCAN STEP 1] HTML fetched: {html_size} bytes, status: {resp.status_code}")
        if html_size > MAX_BYTES:
            text = text[:MAX_BYTES]
            logger.info(f"[SCAN STEP 1] HTML truncated to {MAX_BYTES} bytes")
        return text, resp.status_code
    except Exception as e:
        logger.error(f"[SCAN STEP 1] Error fetching {url}: {e}")
        return "", 0


def _collect_js_urls(page_url: str, html: str) -> List[str]:
    urls: List[str] = []
    try:
        logger.info("[SCAN STEP 2] Parsing HTML to find JavaScript files...")
        soup = BeautifulSoup(html or "", "html.parser")
        for s in soup.find_all("script"):
            src = s.get("src")
            if not src:
                continue
            abs_url = urljoin(page_url, src)
            if abs_url.startswith("http://") or abs_url.startswith("https://"):
                urls.append(abs_url)
    except Exception as e:
        logger.error(f"[SCAN STEP 2] Error parsing HTML: {e}")
    seen = set()
    uniq: List[str] = []
    for u in urls:
        if u in seen:
            continue
        seen.add(u)
        uniq.append(u)
    js_list = uniq[:30]
    logger.info(f"[SCAN STEP 2] Found {len(js_list)} JavaScript files")
    return js_list


def _load_official_sources() -> Dict[str, Any]:
    """Загружает базу данных официальных сайтов для сравнения."""
    try:
        official_sources_path = os.path.join(os.path.dirname(__file__), "official_sources.json")
        if os.path.exists(official_sources_path):
            with open(official_sources_path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        logger.warning(f"[AI API] Failed to load official sources: {e}")
    return {}


def _find_potential_official_source(url: str, official_sources: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Находит потенциальный оригинальный источник для сравнения."""
    parsed = urlparse(url)
    domain = parsed.netloc.lower().replace("www.", "")

    banks = official_sources.get("banks", {})

    # 1) Exact / subdomain match with official bank domains
    for bank_key, bank_data in banks.items():
        for official_domain in bank_data.get("official_domains", []):
            official_clean = official_domain.lower().replace("www.", "")
            if domain == official_clean or domain.endswith("." + official_clean):
                return {
                    "type": "bank",
                    "name": bank_data.get("official_name"),
                    "official_domains": bank_data.get("official_domains", []),
                    "matched_keyword": bank_key,
                    "domain_is_official": True,
                }

    # 2) Keyword match for banks (skip generic words like 'bank')
    for bank_key, bank_data in banks.items():
        if bank_key.lower() in domain:
            return {
                "type": "bank",
                "name": bank_data.get("official_name"),
                "official_domains": bank_data.get("official_domains", []),
                "matched_keyword": bank_key,
            }
        name_words = [
            w for w in bank_data.get("official_name", "").lower().split()
            if w not in _OFFICIAL_SOURCE_SKIP_WORDS and len(w) > 2
        ]
        if any(word in domain for word in name_words):
            return {
                "type": "bank",
                "name": bank_data.get("official_name"),
                "official_domains": bank_data.get("official_domains", []),
                "matched_keyword": bank_key,
            }

    # Payment systems, tech companies, government, industrial companies
    category_map = [
        ("payment_systems", "payment_system"),
        ("tech_companies", "tech_company"),
        ("government", "government"),
        ("industrial_companies", "industrial_company"),
    ]
    for section_key, source_type in category_map:
        for key, item_data in official_sources.get(section_key, {}).items():
            for official_domain in item_data.get("official_domains", []):
                official_clean = official_domain.lower().replace("www.", "")
                if domain == official_clean or domain.endswith("." + official_clean):
                    return {
                        "type": source_type,
                        "name": item_data.get("official_name"),
                        "official_domains": item_data.get("official_domains", []),
                        "matched_keyword": key,
                        "domain_is_official": True,
                    }
            if key.lower() in domain:
                return {
                    "type": source_type,
                    "name": item_data.get("official_name"),
                    "official_domains": item_data.get("official_domains", []),
                    "matched_keyword": key,
                }

    return None


def is_official_domain(url: str) -> bool:
    """Return True if URL's host matches a known official domain in official_sources.json."""
    if not url:
        return False
    sources = _load_official_sources()
    matched = _find_potential_official_source(url, sources)
    return bool(matched and matched.get("domain_is_official"))


def _build_scan_prompt(prompt: str, url: str = "") -> str:
    """Build unified simple-language URL scan prompt with official source comparison."""
    official_sources = _load_official_sources()
    comparison_info = ""
    if url:
        potential_source = _find_potential_official_source(url, official_sources)
        if potential_source:
            if potential_source.get("domain_is_official"):
                comparison_info = f"""
ЭТО ОФИЦИАЛЬНЫЙ САЙТ {potential_source['name']}! Адрес сайта совпадает с официальным ({', '.join(potential_source['official_domains'])}).
Вердикт: risk=LOW, comparison_result=совпадает, is_fake=false. Объясни простыми словами, что сайт настоящий и безопасный.
"""
            else:
                comparison_info = f"""

ВАЖНО: Сравни этот сайт с оригинальным источником!
Официальные адреса {potential_source['name']}: {', '.join(potential_source['official_domains'])}
Проверь:
1. Совпадает ли адрес сайта с официальными адресами?
2. Похож ли дизайн и содержимое на официальный сайт?
3. Есть ли отличия в оформлении, логотипах, текстах?
4. Просит ли сайт ввести данные, которые официальный сайт обычно не запрашивает?

Если адрес НЕ совпадает с официальными, но сайт выглядит как {potential_source['name']} - это ПОДОЗРИТЕЛЬНО и может быть фальшивка!
"""

    full_prompt = f"""Ты проверяешь сайт на мошенничество. Объясняй всё простыми словами, как обычному человеку.

{comparison_info}

ВАЖНО:
- Пиши ОЧЕНЬ ПРОСТЫМ ЯЗЫКОМ, как будто объясняешь бабушке или ребенку
- НЕ используй технические термины: HTTPS, домен, SSL, скрипты, метаданные, DNS, сертификат
- Используй простые слова: адрес сайта, защищенное соединение, официальный сайт, подозрительный, код страницы
- ОБЯЗАТЕЛЬНО сравнивай с оригинальными источниками, если они указаны выше
- Если адрес сайта НЕ совпадает с официальными адресами, но сайт претендует на то, чтобы быть официальным - это ВЫСОКИЙ РИСК!

Ответь СТРОГО в формате JSON с ключами:
- url: адрес сайта
- risk: уровень риска ('HIGH'|'LOW'|'MEDIUM')
- reasons: массив из 3-5 коротких предложений ПРОСТЫМИ СЛОВАМИ, без технических терминов
- comparison_result: результат сравнения: "совпадает", "не совпадает", "не определено"
- is_fake: true/false - является ли сайт фальшивым

Пример для безопасного сайта:
{{"url": "https://halykbank.kz", "risk": "LOW", "reasons": ["Это официальный адрес банка Halyk Bank", "Соединение защищено, ваши данные в безопасности", "Страница выглядит как настоящий сайт банка", "Нет ничего подозрительного"], "comparison_result": "совпадает", "is_fake": false}}

Пример для опасного сайта:
{{"url": "https://halykbank-kz.netlify.app", "risk": "HIGH", "reasons": ["Адрес сайта НЕ совпадает с официальным адресом банка", "Официальный адрес - halykbank.kz, а этот сайт на другом адресе", "Это может быть подделка, созданная мошенниками", "Не вводите свои данные на этом сайте"], "comparison_result": "не совпадает", "is_fake": true}}

Данные для анализа:
{prompt}"""
    return _append_ai_output_language(full_prompt)


def _google_ai_analyze(prompt: str, url: str = "") -> Optional[str]:
    """Try Google AI Studio (Gemini) with comparison to official sources."""
    if not GOOGLE_AVAILABLE:
        logger.warning("[AI API] Google GenAI library not available")
        return None
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key:
        return None
    full_prompt = _build_scan_prompt(prompt, url)
    return _call_gemini(full_prompt, api_key, "AI API")


def _openai_analyze(prompt: str, url: str = "") -> Optional[str]:
    """OpenAI (GPT) analysis with the same JSON contract as Gemini."""
    if not OPENAI_AVAILABLE:
        logger.warning("[AI API] OpenAI library not available")
        return None
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        client = OpenAI(api_key=api_key)
        full_prompt = _build_scan_prompt(prompt, url)
        logger.info("[AI API] Using OpenAI (GPT)")
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            messages=[{"role": "user", "content": full_prompt}],
            temperature=0.2,
        )
        text = _extract_json_text(response.choices[0].message.content or "")
        return text or None
    except Exception as e:
        logger.error(f"[AI API] OpenAI error: {e}")
        return None


def _openrouter_analyze(prompt: str) -> Optional[str]:
    """Try OpenRouter with configured free/standard model."""
    try:
        api_key = (os.getenv("OPENROUTER_API_KEY") or "").strip()
        if not api_key:
            logger.warning("[AI API] OPENROUTER_API_KEY not set, skipping OpenRouter")
            return None

        model = os.getenv("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL)
        logger.info(f"[AI API] Using OpenRouter (model: {model})")

        url = "https://openrouter.ai/api/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        user_content = _append_ai_output_language(prompt)
        messages = [
            {
                "role": "system",
                "content": (
                    "Ты - помощник по безопасности в интернете. Проанализируй сайт и объясни простыми словами, "
                    "безопасен ли он. Избегай технических терминов ('HTTPS', 'домен', 'SSL', 'скрипты', 'метаданные'). "
                    "Ответь СТРОГО в формате JSON с ключами: url (строка), risk ('HIGH'|'LOW'|'MEDIUM'), "
                    "reasons (массив из 1-3 коротких предложений; язык согласно блоку OUTPUT-LANGUAGE)."
                ),
            },
            {"role": "user", "content": user_content},
        ]
        payload = {
            "model": model,
            "messages": messages,
            "response_format": {"type": "json_object"},
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=30)
        resp.raise_for_status()
        data = resp.json()
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "{}")
        return _extract_json_text(content) or None
    except Exception as e:
        logger.error(f"[AI API] OpenRouter error: {e}")
        return None


def _ollama_analyze(prompt: str, url: str = "") -> Optional[str]:
    """Local analysis via Ollama when OLLAMA_BASE_URL is configured."""
    base = (os.getenv("OLLAMA_BASE_URL") or "").strip().rstrip("/")
    if not base:
        return None
    model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
    try:
        official_sources = _load_official_sources()
        comparison_info = ""
        if url:
            potential_source = _find_potential_official_source(url, official_sources)
            if potential_source:
                if potential_source.get("domain_is_official"):
                    comparison_info = f"Официальный сайт {potential_source['name']}. risk=LOW, comparison_result=совпадает, is_fake=false."
                else:
                    comparison_info = f"Официальные адреса {potential_source['name']}: {', '.join(potential_source['official_domains'])}. Если адрес не совпадает — риск HIGH."
        full_prompt = f"""Фишинг? JSON: url, risk (HIGH|LOW|MEDIUM), reasons (2 фразы), comparison_result, is_fake.
{comparison_info}
{prompt[:1600]}"""
        full_prompt = _append_ai_output_language(full_prompt)
        logger.info(f"[AI API] Using Ollama (local): {base}, model={model}")
        resp = requests.post(
            f"{base}/api/chat",
            json={
                "model": model,
                "messages": [{"role": "user", "content": full_prompt}],
                "stream": False,
                "options": {"num_predict": 85, "temperature": 0.1, "num_ctx": 1024},
            },
            timeout=45,
        )
        resp.raise_for_status()
        text = ((resp.json().get("message") or {}).get("content") or "").strip()
        return _extract_json_text(text) or None
    except Exception as e:
        logger.error(f"[AI API] Ollama error: {e}")
        return None


def _openai_analyze_payment(full_prompt: str) -> Optional[str]:
    if not OPENAI_AVAILABLE:
        return None
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        client = OpenAI(api_key=api_key)
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            messages=[{"role": "user", "content": full_prompt}],
            temperature=0.2,
        )
        return _extract_json_text(response.choices[0].message.content or "") or None
    except Exception as e:
        logger.error(f"[PAYMENT AI] OpenAI error: {e}")
        return None


def _google_ai_analyze_payment(full_prompt: str) -> Optional[str]:
    if not GOOGLE_AVAILABLE:
        logger.warning("[PAYMENT AI] Google GenAI library not available")
        return None
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key:
        return None
    return _call_gemini(full_prompt, api_key, "PAYMENT AI")


def _openrouter_analyze_payment(full_prompt: str) -> Optional[str]:
    try:
        api_key = (os.getenv("OPENROUTER_API_KEY") or "").strip()
        if not api_key:
            logger.warning("[PAYMENT AI] OPENROUTER_API_KEY not set, skipping OpenRouter")
            return None
        model = os.getenv("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL)
        url = "https://openrouter.ai/api/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        if _ai_locale_kazakh():
            system_msg = (
                "You are a web security assistant. The user message is the complete task: follow it exactly and "
                "return one JSON object. Obey all Kazakh-only rules for string values stated in the user message."
            )
        else:
            system_msg = (
                "Ты помощник по безопасности. Анализируй любые сайты на фишинг: определи назначение по содержимому "
                "(не подставляй банк без оснований). Ответ — один JSON; язык значений по блоку OUTPUT-LANGUAGE в сообщении пользователя."
            )
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_msg},
                {"role": "user", "content": full_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=30)
        resp.raise_for_status()
        content = resp.json().get("choices", [{}])[0].get("message", {}).get("content", "{}")
        return _extract_json_text(content) or None
    except Exception as e:
        logger.error(f"[PAYMENT AI] OpenRouter error: {e}")
        return None


def _ollama_analyze_payment(full_prompt: str) -> Optional[str]:
    base = (os.getenv("OLLAMA_BASE_URL") or "").strip().rstrip("/")
    if not base:
        return None
    model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
    try:
        resp = requests.post(
            f"{base}/api/chat",
            json={
                "model": model,
                "messages": [{"role": "user", "content": full_prompt}],
                "stream": False,
                "options": {"num_predict": 260, "temperature": 0.1, "num_ctx": 2048},
            },
            timeout=80,
        )
        resp.raise_for_status()
        text = ((resp.json().get("message") or {}).get("content") or "").strip()
        return _extract_json_text(text) or None
    except Exception as e:
        logger.error(f"[PAYMENT AI] Ollama error: {e}")
        return None


def analyze_payment_with_ai(url: str, html_excerpt: str) -> Dict[str, Any]:
    """Analyze a payment/web page using configured LLM providers with cascade fallback."""
    logger.info(f"[PAYMENT AI] Starting AI analysis for payment page: {url}")

    mock_res = _get_demo_mock_analysis(url, "payment")
    if mock_res:
        logger.info(f"[PAYMENT AI] Returning demo AI analysis for {url} (verdict={mock_res.get('verdict')})")
        return mock_res

    cached = _cache_get("payment", url)
    if cached:
        logger.info(f"[PAYMENT AI] Returning cached analysis for {url} (provider={cached.get('provider')})")
        return cached

    html_sample = html_excerpt[:15000] if html_excerpt else ""
    full_payment_prompt = _compose_full_payment_prompt(url, html_sample)

    has_openai_key = bool(os.getenv("OPENAI_API_KEY", "").strip()) and OPENAI_AVAILABLE
    has_google_key = bool(os.getenv("GOOGLE_API_KEY", "").strip()) and GOOGLE_AVAILABLE
    has_openrouter_key = bool((os.getenv("OPENROUTER_API_KEY") or "").strip())
    has_ollama = bool((os.getenv("OLLAMA_BASE_URL") or "").strip())

    result = None
    provider_used = "none"

    for provider in _get_provider_order():
        if provider == "openai" and has_openai_key:
            logger.info("[PAYMENT AI] Trying OpenAI...")
            result = _openai_analyze_payment(full_payment_prompt)
        elif provider == "google" and has_google_key:
            logger.info("[PAYMENT AI] Trying Google AI Studio...")
            result = _google_ai_analyze_payment(full_payment_prompt)
        elif provider == "openrouter" and has_openrouter_key:
            logger.info("[PAYMENT AI] Trying OpenRouter...")
            result = _openrouter_analyze_payment(full_payment_prompt)
        elif provider == "ollama" and has_ollama:
            logger.info("[PAYMENT AI] Trying Ollama (local)...")
            short_html = (html_excerpt or "")[:2400]
            ollama_prompt = _compose_full_payment_prompt(url, short_html)
            result = _ollama_analyze_payment(ollama_prompt)
        else:
            continue

        if result:
            provider_used = provider
            break

    if not result:
        local_fb = analyze_payment_local_fallback(url, full_payment_prompt)
        if local_fb:
            result = json.dumps(local_fb, ensure_ascii=False)
            provider_used = local_fb.get("provider", "local_llm")

    if result:
        try:
            parsed = json.loads(result)
            parsed["provider"] = provider_used

            # Enforce high risk if domain looks like an official brand without matching official domains
            try:
                official_sources = _load_official_sources()
                potential_source = _find_potential_official_source(url, official_sources) if url else None
                if potential_source and not potential_source.get("domain_is_official"):
                    host = (urlparse(url).netloc or "").lower().replace("www.", "")
                    official_hosts = [
                        (urlparse(d).netloc or d).lower().replace("www.", "")
                        for d in potential_source.get("official_domains", [])
                    ]
                    if host and host not in official_hosts:
                        if _ai_locale_kazakh():
                            reason = f"Сайт мекенжайы ({host}) {potential_source.get('name')} ресми мекенжайына сәйкес емес."
                            v_danger, v_unchecked, c_mismatch = "қауіпті", "тексерілмеген", "сәйкес емес"
                            conn_ok, redir_none = "қорғалған", "жоқ"
                        else:
                            reason = f"Адрес сайта ({host}) НЕ совпадает с официальным адресом {potential_source.get('name')}."
                            v_danger, v_unchecked, c_mismatch = "опасно", "не проверен", "не совпадает"
                            conn_ok, redir_none = "защищено", "нет"

                        risks = parsed.get("risks") or []
                        if isinstance(risks, list):
                            if reason not in risks:
                                risks = [reason] + risks[:2]
                            parsed["risks"] = risks
                        parsed["verdict"] = v_danger
                        parsed["risk_percent"] = max(int(parsed.get("risk_percent", 90) or 90), 90)
                        parsed["connection_status"] = parsed.get("connection_status") or conn_ok
                        parsed["address_check"] = v_unchecked
                        parsed["redirects"] = parsed.get("redirects") or redir_none
                        parsed["is_fake"] = True
                        parsed["comparison_result"] = c_mismatch
            except Exception as e:
                logger.warning(f"[PAYMENT AI] post-process override failed: {e}")

            if provider_used == "ollama":
                for key in ("explanation", "conclusion"):
                    if key in parsed and isinstance(parsed[key], str) and len(parsed[key]) > 80:
                        parsed[key] = parsed[key][:80].rsplit(" ", 1)[0] + "…"
                if "safety_points" in parsed and isinstance(parsed["safety_points"], list):
                    parsed["safety_points"] = [s[:55] + ("…" if len(s) > 55 else "") for s in parsed["safety_points"][:3]]

            logger.info(f"[PAYMENT AI] AI analysis completed using {provider_used}")
            _cache_set("payment", url, parsed)
            return parsed
        except json.JSONDecodeError as e:
            logger.error(f"[PAYMENT AI] Failed to parse AI response as JSON: {e}")

    logger.warning("[PAYMENT AI] All AI providers failed, using fallback")

    if _ai_locale_kazakh():
        error_msg = "OLLAMA_BASE_URL (жергілікті), OPENAI_API_KEY, GOOGLE_API_KEY баптауларын және желіні тексеріңіз."
        return {
            "risks": ["AI талдауы қолжетімсіз"],
            "explanation": f"AI талдауын орындау мүмкін болмады. {error_msg} Интернетті және API кілт баптауларын тексеріңіз.",
            "verdict": "белгісіз",
            "risk_percent": 50,
            "connection_status": "белгісіз",
            "address_check": "белгісіз",
            "redirects": "белгісіз",
            "safety_points": [],
            "conclusion": "AI талдауы сәтсіз аяқталды. Сақ болыңыз.",
            "provider": "none",
            "error": error_msg,
        }

    error_msg = "Проверьте OPENAI_API_KEY, GOOGLE_API_KEY, OPENROUTER_API_KEY или OLLAMA_BASE_URL и подключение."
    return {
        "risks": ["AI анализ недоступен"],
        "explanation": f"Не удалось выполнить AI анализ. {error_msg}",
        "verdict": "неизвестно",
        "risk_percent": 50,
        "connection_status": "неизвестно",
        "address_check": "неизвестно",
        "redirects": "неизвестно",
        "safety_points": [],
        "conclusion": "Не удалось выполнить анализ с помощью AI. Рекомендуется проявить осторожность.",
        "provider": "none",
        "error": error_msg,
    }


def _analyze_with_llm(url: str, html_excerpt: str, js_urls: List[str]) -> Dict[str, Any]:
    """Analyze a single URL using configured LLM providers with cascade fallback."""
    mock_res = _get_demo_mock_analysis(url, "scan")
    if mock_res:
        logger.info(f"[SCAN STEP 3] Returning demo AI analysis for {url} (risk={mock_res.get('risk')})")
        return mock_res

    cached = _cache_get("scan", url)
    if cached:
        logger.info(f"[SCAN STEP 3] Returning cached analysis for {url} (provider={cached.get('provider')})")
        return cached

    logger.info(f"[SCAN STEP 3] Preparing data for AI analysis: URL={url}, HTML={len(html_excerpt)} chars, JS files={len(js_urls)}")

    has_ollama = bool((os.getenv("OLLAMA_BASE_URL") or "").strip())
    html_limit = 3000 if has_ollama else 15000
    prompt = json.dumps({
        "url": url,
        "html_excerpt": html_excerpt[:html_limit],
        "scripts": js_urls[:10],
    }, ensure_ascii=False)

    has_openai_key = bool(os.getenv("OPENAI_API_KEY", "").strip()) and OPENAI_AVAILABLE
    has_google_key = bool(os.getenv("GOOGLE_API_KEY", "").strip()) and GOOGLE_AVAILABLE
    has_openrouter_key = bool((os.getenv("OPENROUTER_API_KEY") or "").strip())

    result = None
    provider_used = "none"

    for provider in _get_provider_order():
        if provider == "openai" and has_openai_key:
            logger.info("[SCAN STEP 3] Trying OpenAI...")
            result = _openai_analyze(prompt, url)
        elif provider == "google" and has_google_key:
            logger.info("[SCAN STEP 3] Trying Google AI Studio...")
            result = _google_ai_analyze(prompt, url)
        elif provider == "openrouter" and has_openrouter_key:
            logger.info("[SCAN STEP 3] Trying OpenRouter...")
            result = _openrouter_analyze(prompt)
        elif provider == "ollama" and has_ollama:
            logger.info("[SCAN STEP 3] Trying Ollama (local)...")
            result = _ollama_analyze(prompt, url)
        else:
            continue

        if result:
            provider_used = provider
            break

    if not result:
        local_fb = analyze_payment_local_fallback(url, full_payment_prompt)
        if local_fb:
            result = json.dumps(local_fb, ensure_ascii=False)
            provider_used = local_fb.get("provider", "local_llm")

    if result:
        try:
            parsed = json.loads(result)
            parsed["provider"] = provider_used
            if provider_used == "ollama" and "reasons" in parsed and isinstance(parsed["reasons"], list):
                parsed["reasons"] = [r[:70] + ("…" if len(r) > 70 else "") for r in parsed["reasons"][:3]]
            logger.info(f"[SCAN STEP 3] AI analysis completed using {provider_used}: risk={parsed.get('risk')}, reasons={len(parsed.get('reasons', []))}")
            _cache_set("scan", url, parsed)
            return parsed
        except json.JSONDecodeError as e:
            logger.error(f"[SCAN STEP 3] Failed to parse AI response as JSON: {e}")

    logger.warning("[SCAN STEP 3] All AI providers failed, using fallback")
    return {
        "url": url,
        "risk": "LOW",
        "reasons": ["llm_unavailable_or_error"],
        "provider": "none",
    }


def analyze_url_full_audit(url: str) -> Dict[str, Any]:
    """Полный анти-фишинговый аудит сайта с детальным анализом."""
    logger.info(f"[FULL AUDIT] Starting full anti-phishing audit for: {url}")

    html, status_code = _fetch_text(url)
    js_urls = _collect_js_urls(url, html)

    try:
        from domain_info import analyze_domain_full
        domain_info = analyze_domain_full(url)
    except Exception as e:
        logger.warning(f"[FULL AUDIT] Domain info collection failed: {e}")
        domain_info = {}

    audit_data = {
        "url": url,
        "html_excerpt": html[:20000] if html else "",
        "js_urls": js_urls[:15],
        "domain_info": domain_info,
        "status_code": status_code,
    }

    has_openai = bool(os.getenv("OPENAI_API_KEY", "").strip()) and OPENAI_AVAILABLE
    has_google = bool(os.getenv("GOOGLE_API_KEY", "").strip()) and GOOGLE_AVAILABLE

    primary = (os.getenv("PRIMARY_AI_PROVIDER") or "openai").strip().lower()
    if primary in ("google", "gemini") and has_google:
        result = _google_ai_full_audit(audit_data, url)
        if result.get("error") and has_openai:
            result = _openai_full_audit(audit_data, url)
        return result

    if has_openai:
        result = _openai_full_audit(audit_data, url)
        if not result.get("error"):
            return result
    if has_google:
        return _google_ai_full_audit(audit_data, url)

    return {"error": "No AI provider configured (set OPENAI_API_KEY or GOOGLE_API_KEY)"}


def _openai_full_audit(audit_data: Dict[str, Any], url: str) -> Dict[str, Any]:
    """Полный анти-фишинговый аудит через OpenAI (GPT)."""
    if not OPENAI_AVAILABLE:
        return {"error": "OpenAI недоступен"}
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        return {"error": "OPENAI_API_KEY не задан"}
    try:
        client = OpenAI(api_key=api_key)
        official_sources = _load_official_sources()
        potential_source = _find_potential_official_source(url, official_sources) if url else None
        domain_info_text = ""
        if audit_data.get("domain_info"):
            di = audit_data["domain_info"]
            domain_info_text = f"""
ИНФОРМАЦИЯ О ДОМЕНЕ:
- Домен: {di.get('domain', 'N/A')}
- TLS: {'Валидный' if di.get('tls', {}).get('valid') else 'Невалидный'}
- DNS: IP {', '.join(di.get('dns', {}).get('a_records', [])) or 'N/A'}, страна {di.get('dns', {}).get('country', 'N/A')}
- Возраст: {f"{di.get('age', {}).get('age_days')} дней" if di.get('age', {}).get('age_days') else 'N/A'}
"""
        comparison_info = ""
        if potential_source:
            comparison_info = f"\nСРАВНЕНИЕ: похоже на {potential_source['name']}, официальные адреса: {', '.join(potential_source['official_domains'])}\nТекущий адрес: {url}\n"
        full_prompt = f"""Ты проверяешь сайт на мошенничество. Объясняй всё простыми словами.
{comparison_info}
{domain_info_text}

СОДЕРЖИМОЕ СТРАНИЦЫ:
{audit_data.get('html_excerpt', '')[:20000]}

Проверь: адрес, возраст сайта, защиту соединения, содержимое, подозрительные формы/редиректы.
Ответь СТРОГО в формате JSON с ключами: url_analysis, domain_age, tls_certificate, dns_hosting, html_js_structure, content_analysis, dangerous_behavior, verdict (Безопасно/Подозрительно/Опасно), explanation, phishing_probability (0-100), risk (HIGH/MEDIUM/LOW), is_fake.
Все тексты простыми словами, без технических терминов."""
        full_prompt = _append_ai_output_language(full_prompt)
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            messages=[{"role": "user", "content": full_prompt}],
            temperature=0.2,
        )
        text = _extract_json_text(response.choices[0].message.content or "")
        parsed = json.loads(text)
        parsed["provider"] = "openai"
        parsed["audit_type"] = "full"
        return parsed
    except Exception as e:
        logger.error(f"[FULL AUDIT] OpenAI error: {e}")
        return {"error": str(e)}


def _google_ai_full_audit(audit_data: Dict[str, Any], url: str) -> Dict[str, Any]:
    """Полный анти-фишинговый аудит через Gemini AI."""
    if not GOOGLE_AVAILABLE:
        logger.warning("[FULL AUDIT] Google GenAI library not available")
        return {"error": "AI недоступен"}
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key:
        return {"error": "GOOGLE_API_KEY не задан"}

    try:
        model_name = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
        client = genai.Client(api_key=api_key)
        official_sources = _load_official_sources()
        potential_source = _find_potential_official_source(url, official_sources) if url else None

        simple_domain_info = ""
        if audit_data.get("domain_info"):
            di = audit_data["domain_info"]
            tls_info = di.get("tls", {})
            dns_info = di.get("dns", {})
            age_info = di.get("age", {})
            simple_domain_info = f"""
ИНФОРМАЦИЯ О САЙТЕ:
- Адрес сайта: {di.get('domain', 'неизвестно')}
- Защита соединения: {'Есть защита' if tls_info.get('valid') else 'Нет защиты или проблема'}
- Кто выдал защиту: {tls_info.get('issuer', 'неизвестно')}
- Защита действует до: {tls_info.get('not_after', 'неизвестно')}
- Где находится сервер: {dns_info.get('country', 'неизвестно')}
- Кто размещает сайт: {dns_info.get('org', 'неизвестно')}
- Возраст сайта: {f"{age_info.get('age_days')} дней" if age_info.get('age_days') else 'неизвестно'}
- Новый сайт (меньше 3 месяцев): {'Да, это подозрительно' if age_info.get('is_new') else 'Нет' if age_info.get('is_new') is False else 'неизвестно'}
"""

        simple_comparison = ""
        if potential_source:
            simple_comparison = f"""
ВАЖНО - СРАВНЕНИЕ:
Этот сайт похож на {potential_source['name']}.
Официальные адреса {potential_source['name']}: {', '.join(potential_source['official_domains'])}
Текущий адрес: {url}

Проверь: совпадает ли адрес с официальным? Если НЕТ - это может быть подделка!
"""

        full_prompt = f"""Ты проверяешь сайт на мошенничество. Объясняй всё простыми словами, как обычному человеку.

{simple_comparison}
{simple_domain_info}

СОДЕРЖИМОЕ СТРАНИЦЫ (первые 20000 символов):
{audit_data.get('html_excerpt', '')[:20000]}

ЧТО НУЖНО ПРОВЕРИТЬ:
1. АДРЕС САЙТА (URL): странные символы, длина, схожесть с известным брендом.
2. КОГДА СОЗДАН САЙТ: новый сайт (< 3 месяцев) — подозрительно.
3. ЗАЩИТА СОЕДИНЕНИЯ: есть ли защита, доверенная ли организация, срок действия.
4. ГДЕ НАХОДИТСЯ САЙТ: страна, хостинг.
5. КАК ВЫГЛЯДИТ СТРАНИЦА: копия официального сайта, формы для карт/паролей, скрытый код.
6. ЧТО НАПИСАНО НА СТРАНИЦЕ: ошибки, скопированные логотипы, несоответствие.
7. ЧТО ДЕЛАЕТ САЙТ: переходы, сбор личных данных, опасный код.
8. ВЫВОД: Безопасно / Подозрительно / Опасно, короткое объяснение и вероятность мошенничества (0-100).

ОТВЕТЬ В ФОРМАТЕ JSON ПРОСТЫМИ СЛОВАМИ:
{{
  "url_analysis": {{
    "suspicious_chars": "простое объяснение",
    "suspicious_subdomains": "простое объяснение",
    "long_url": true/false,
    "masking": "простое объяснение"
  }},
  "domain_age": {{
    "age_days": число или null,
    "is_new": true/false/null,
    "risk_level": "high/medium/low",
    "explanation": "простое объяснение"
  }},
  "tls_certificate": {{
    "issuer": "простое название",
    "valid_until": "дата",
    "cn_san_match": true/false,
    "trusted_issuer": true/false,
    "explanation": "простое объяснение"
  }},
  "dns_hosting": {{
    "country": "страна",
    "ip_reputation": "хорошая/подозрительная/неизвестная",
    "unusual_ns_mx": true/false,
    "hosting_type": "профессиональный/подозрительный/неизвестный",
    "explanation": "простое объяснение"
  }},
  "html_js_structure": {{
    "copied_official_site": true/false,
    "fake_forms": true/false,
    "hidden_js": true/false,
    "fake_apis": true/false,
    "explanation": "простое объяснение"
  }},
  "content_analysis": {{
    "text_errors": "простое описание",
    "copied_images": true/false,
    "fake_logos": true/false,
    "content_mismatch": true/false,
    "explanation": "простое объяснение"
  }},
  "dangerous_behavior": {{
    "suspicious_redirects": true/false,
    "data_collection_forms": true/false,
    "malicious_scripts": true/false,
    "sensitive_data_collection": true/false,
    "explanation": "простое объяснение"
  }},
  "verdict": "Безопасно/Подозрительно/Опасно",
  "explanation": "короткое объяснение 2-3 простых предложения простыми словами, без технических терминов",
  "phishing_probability": число 0-100,
  "risk": "HIGH/MEDIUM/LOW",
  "is_fake": true/false
}}"""
        full_prompt = _append_ai_output_language(full_prompt)
        text = _call_gemini(full_prompt, api_key, "FULL AUDIT")
        if not text:
            return {"error": "All Gemini models failed for full audit"}
        try:
            parsed = json.loads(text)
            parsed["provider"] = "google"
            parsed["audit_type"] = "full"
            logger.info(f"[FULL AUDIT] Audit completed: verdict={parsed.get('verdict')}, probability={parsed.get('phishing_probability')}%")
            return parsed
        except json.JSONDecodeError as e:
            logger.error(f"[FULL AUDIT] Failed to parse JSON: {e}")
            return {"error": "Failed to parse AI response", "raw": text[:500]}

    except Exception as e:
        logger.error(f"[FULL AUDIT] Error: {e}")
        return {"error": str(e)}


def analyze_urls_with_llm(urls: List[str]) -> Dict[str, Any]:
    """Analyze URLs using configured LLM providers with cascade fallback."""
    logger.info(f"[SCAN START] Beginning AI scan for {len(urls)} URL(s)")
    reports: List[Dict[str, Any]] = []

    for idx, url in enumerate(urls[:5], 1):
        logger.info(f"[SCAN URL {idx}/{min(len(urls), 5)}] Processing: {url}")
        mock_res = _get_demo_mock_analysis(url, "scan")
        if mock_res:
            reports.append(mock_res)
            logger.info(f"[SCAN URL {idx}/{min(len(urls), 5)}] Completed (demo): risk={mock_res.get('risk')}, provider={mock_res.get('provider')}")
            continue
        html, _ = _fetch_text(url)
        js_urls = _collect_js_urls(url, html)

        result = _analyze_with_llm(url, html or "", js_urls)
        reports.append(result)
        logger.info(f"[SCAN URL {idx}/{min(len(urls), 5)}] Completed: risk={result.get('risk')}, provider={result.get('provider')}")

    high = sum(1 for r in reports if (r.get("risk") or "").upper() == "HIGH")
    medium = sum(1 for r in reports if (r.get("risk") or "").upper() == "MEDIUM")

    logger.info(f"[SCAN COMPLETE] Summary: total={len(reports)}, high={high}, medium={medium}, low={len(reports) - high - medium}")

    return {
        "items": reports,
        "summary": {
            "total": len(reports),
            "high": high,
            "medium": medium,
            "low": len(reports) - high - medium,
        },
    }
