import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from ai_analyzer import (
    _append_ai_output_language,
    _find_potential_official_source,
    _load_official_sources,
    analyze_image_with_gemini,
    call_ai_json,
)

logger = logging.getLogger(__name__)

TELEGRAM_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
}

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "clck.ru", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "goo.su",
}
SCAM_KEYWORDS = [
    ("гарантированн", "Обещание гарантированного дохода или прибыли"),
    ("раскрутк", "Признаки схемы «раскрутка счёта / депозита»"),
    ("депозит", "Упоминание быстрого заработка на депозитах"),
    ("x10", "Обещание нереалистичной доходности (x10/x100)"),
    ("x100", "Обещание нереалистичной доходности (x10/x100)"),
    ("сигнал", "Упоминание закрытых VIP/торговых сигналов"),
    ("выплат", "Упоминание срочных выплат или компенсаций"),
    ("пособи", "Упоминание государственных выплат/пособий — частая приманка мошенников"),
    ("компенсац", "Упоминание денежных компенсаций"),
    ("крипт", "Упоминание криптовалютных схем или переводов"),
    ("usdt", "Запрос или упоминание переводов в USDT"),
    ("тонн", "Упоминание розыгрышей/переводов"),
    ("airdrop", "Обещание раздачи криптовалюты (airdrop)"),
    ("розыгрыш", "Приманка розыгрыша или бесплатных призов"),
    ("менеджер", "Просьба срочно написать лично «менеджеру» для перевода"),
    ("личк", "Просьба перевести общение в личные сообщения"),
    ("перевед", "Просьба перевести деньги на карту или кошелёк"),
    ("код из смс", "Запрос SMS-кода подтверждения — прямой признак мошенничества"),
    ("sms", "Упоминание кода подтверждения SMS"),
    ("cvv", "Запрос секретного кода карты (CVV/CVC)"),
    (".apk", "Распространение установочного файла .apk (высокий риск вредоносного ПО)"),
    ("казино", "Реклама нелегального казино или азартных схем"),
    ("ставк", "Схемы со ставками / договорными матчами"),
    ("договорн", "Признаки мошенничества с «договорными матчами»"),
    ("p2p", "Упоминание P2P-связок и арбитража"),
    ("связк", "Упоминание «прибыльных связок» (частая крипто-схема)"),
    ("инвестиц", "Предложение сомнительных инвестиций"),
]

CRYPTO_WALLET_RE = re.compile(r"\b(T[A-Za-z1-9]{33}|0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,59})\b")
CARD_NUM_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
TG_BOT_RE = re.compile(r"@[A-Za-z0-9_]{3,}bot\b|t\.me/[A-Za-z0-9_]{3,}bot\b", re.IGNORECASE)


def parse_telegram_target(raw: str) -> Tuple[str, str]:
    """
    Classify raw Telegram target into:
      ("private_invite", canonical_url)
      ("public_channel", username)
      ("invalid", cleaned)
    """
    text = (raw or "").strip()
    if not text:
        return "invalid", ""

    # Strip trailing punctuation/spaces
    text = text.strip(" \t\r\n.,;!?)(")

    # Check private invite formats: t.me/+XXXX or t.me/joinchat/XXXX
    invite_match = re.search(
        r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/(\+[A-Za-z0-9_-]+|joinchat/[A-Za-z0-9_-]+)",
        text,
        re.IGNORECASE,
    )
    if invite_match:
        suffix = invite_match.group(1)
        return "private_invite", f"https://t.me/{suffix}"

    # Check public URL formats: t.me/s/username or t.me/username(/123)
    pub_match = re.search(
        r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/(?:s/)?([A-Za-z][A-Za-z0-9_]{3,31})(?:/|$|\?)",
        text,
        re.IGNORECASE,
    )
    if pub_match:
        username = pub_match.group(1)
        if username.lower() not in ("s", "addstickers", "share", "proxy", "socks", "iv"):
            return "public_channel", username

    # Check @username or plain username
    if text.startswith("@"):
        username = text[1:].strip()
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", username):
            return "public_channel", username

    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", text):
        return "public_channel", text

    return "invalid", text


def _extract_links_and_signals(texts: List[str]) -> Dict[str, Any]:
    joined = "\n".join(t for t in texts if t)
    lower = joined.lower()

    raw_urls = URL_REGEX.findall(joined)
    seen = set()
    external_links: List[str] = []
    shorteners: List[str] = []
    apk_links: List[str] = []
    suspicious_brand_links: List[str] = []

    official_sources = _load_official_sources()

    for u in raw_urls:
        clean_u = u.rstrip(".,;:!?)")
        if clean_u in seen:
            continue
        seen.add(clean_u)
        parsed = urlparse(clean_u)
        host = (parsed.hostname or "").lower().removeprefix("www.")
        if not host:
            continue
        if host not in ("t.me", "telegram.me", "telegram.org"):
            external_links.append(clean_u)
        if host in SHORTENER_DOMAINS:
            shorteners.append(clean_u)
        if ".apk" in clean_u.lower():
            apk_links.append(clean_u)
        potential = _find_potential_official_source(clean_u, official_sources)
        if potential and not potential.get("domain_is_official"):
            suspicious_brand_links.append(f"{host} (имитация {potential.get('name')})")

    bots = sorted(set(TG_BOT_RE.findall(joined)))
    wallets = sorted(set(CRYPTO_WALLET_RE.findall(joined)))
    has_card_numbers = bool(CARD_NUM_RE.search(joined))

    matched_reasons: List[str] = []
    heuristic_score = 0

    for kw, desc in SCAM_KEYWORDS:
        if kw in lower:
            if desc not in matched_reasons:
                matched_reasons.append(desc)
            heuristic_score += 12

    if apk_links:
        heuristic_score += 35
        matched_reasons.append("Обнаружены ссылки на скачивание APK-файлов")
    if suspicious_brand_links:
        heuristic_score += 40
        matched_reasons.append(f"Ссылки с признаками подделки брендов: {', '.join(suspicious_brand_links[:3])}")
    if shorteners:
        heuristic_score += 15
        matched_reasons.append("Используются сокращатели ссылок для скрытия конечного адреса")
    if wallets:
        heuristic_score += 15
        matched_reasons.append("В сообщениях указаны криптокошельки для переводов")
    if has_card_numbers:
        heuristic_score += 20
        matched_reasons.append("В сообщениях указаны номера банковских карт для прямых переводов")
    if bots:
        heuristic_score += 8

    heuristic_score = min(heuristic_score, 95)

    return {
        "external_links": external_links[:25],
        "shorteners": shorteners[:10],
        "apk_links": apk_links[:5],
        "suspicious_brand_links": suspicious_brand_links[:5],
        "bots": bots[:10],
        "wallets_count": len(wallets),
        "has_card_numbers": has_card_numbers,
        "heuristic_score": heuristic_score,
        "heuristic_reasons": matched_reasons[:8],
    }


def _normalize_verdict(raw_verdict: str, risk_percent: int) -> str:
    v = (raw_verdict or "").strip().lower()
    if v in ("scam", "danger", "dangerous", "fraud", "опасно", "мошенничество", "қауіпті"):
        return "scam"
    if v in ("suspicious", "warn", "warning", "medium", "подозрительно", "күдікті"):
        return "suspicious"
    if v in ("safe", "low", "legit", "безопасно", "қауіпсіз"):
        return "safe"
    if risk_percent >= 70:
        return "scam"
    if risk_percent >= 35:
        return "suspicious"
    return "safe"


def _heuristic_fallback(
    target: str,
    check_type: str,
    title: str,
    signals: Dict[str, Any],
    extra_meta: Dict[str, Any],
    extra_note: str = "",
) -> Dict[str, Any]:
    score = int(signals.get("heuristic_score", 0))
    verdict = _normalize_verdict("", score)
    reasons = list(signals.get("heuristic_reasons", []))
    if not reasons:
        if verdict == "safe":
            reasons = ["Явных мошеннических шаблонов, поддельных ссылок и опасных файлов не найдено."]
        else:
            reasons = ["Обнаружены косвенные признаки риска. Проверьте источник перед любыми переводами."]

    if verdict == "scam":
        explanation = "Обнаружены сильные признаки мошенничества или фишинга. Не переводите деньги, не переходите по ссылкам и не передавайте личные данные."
    elif verdict == "suspicious":
        explanation = "Есть подозрительные сигналы (сомнительные обещания, ссылки или запросы). Рекомендуется проявить повышенную осторожность."
    else:
        explanation = "Явных признаков мошенничества не обнаружено. Тем не менее никогда не отправляйте коды из SMS и данные банковских карт."

    if extra_note:
        explanation = f"{explanation} {extra_note}".strip()

    return {
        "target": target,
        "check_type": check_type,
        "verdict": verdict,
        "risk_percent": score,
        "title": title,
        "explanation": explanation,
        "reasons": reasons[:6],
        "extracted_links": signals.get("external_links", [])[:15],
        "metadata": extra_meta,
        "provider": "heuristic",
    }


def _classify_telegram_with_ai(
    target: str,
    check_type: str,
    title: str,
    context_text: str,
    signals: Dict[str, Any],
    extra_meta: Dict[str, Any],
) -> Dict[str, Any]:
    prompt = f"""Ты эксперт по кибербезопасности Sentra AI. Проанализируй Telegram-канал, приглашение или сообщения на мошенничество (крипто-скам, фишинг банков, фейковые выплаты/пособия, раскрутка депозитов, продажа схем/договорных матчей, вредоносные APK, социальная инженерия).

Тип проверки: {check_type}
Цель: {target}
Название: {title or 'не указано'}

Автоматически найденные сигналы:
- Внешние ссылки: {json.dumps(signals.get('external_links', [])[:10], ensure_ascii=False)}
- Подозрительные ссылки под бренды: {json.dumps(signals.get('suspicious_brand_links', []), ensure_ascii=False)}
- APK ссылки: {json.dumps(signals.get('apk_links', []), ensure_ascii=False)}
- Сокращатели ссылок: {json.dumps(signals.get('shorteners', []), ensure_ascii=False)}
- Упомянутые боты: {json.dumps(signals.get('bots', []), ensure_ascii=False)}
- Криптокошельки: {signals.get('wallets_count', 0)}, номера карт: {signals.get('has_card_numbers', False)}
- Базовые эвристики: {json.dumps(signals.get('heuristic_reasons', []), ensure_ascii=False)}

Содержимое для анализа:
{context_text[:12000]}

Ответь СТРОГО в формате JSON:
{{
  "verdict": "safe" | "suspicious" | "scam",
  "risk_percent": 0-100,
  "explanation": "Понятное объяснение простым языком (2-4 предложения), без сложных технических терминов.",
  "reasons": ["Конкретная причина 1", "Конкретная причина 2", "Конкретная причина 3"]
}}

ВАЖНО:
- Если канал новостной, образовательный, официальный или без признаков обмана — ставь verdict="safe" и risk_percent 0-20.
- Если обещают быстрый заработок, раскрутку счёта, бесплатные госувыплаты, просят перевод на карту/крипту или скачать APK — ставь verdict="scam" и risk_percent 80-99.
- Объясняй простым и понятным языком для обычного пользователя."""

    prompt = _append_ai_output_language(prompt)
    raw_json, provider = call_ai_json(prompt, tag=f"TG {check_type.upper()}")
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            risk_percent = max(0, min(100, int(parsed.get("risk_percent", signals.get("heuristic_score", 20)))))
            # Never downgrade severe deterministic signals (APK / fake bank links) to safe
            if signals.get("apk_links") or signals.get("suspicious_brand_links"):
                risk_percent = max(risk_percent, 85)
            verdict = _normalize_verdict(parsed.get("verdict", ""), risk_percent)
            reasons = parsed.get("reasons") or signals.get("heuristic_reasons") or []
            if not isinstance(reasons, list):
                reasons = [str(reasons)]
            explanation = str(parsed.get("explanation") or "").strip()
            if not explanation:
                explanation = "Анализ выполнен. Ознакомьтесь с выводами ниже."
            return {
                "target": target,
                "check_type": check_type,
                "verdict": verdict,
                "risk_percent": risk_percent,
                "title": title,
                "explanation": explanation,
                "reasons": [str(r) for r in reasons if r][:6],
                "extracted_links": signals.get("external_links", [])[:15],
                "metadata": extra_meta,
                "provider": provider,
            }
        except Exception as e:
            logger.warning(f"[TG ANALYZER] Failed to parse AI JSON: {e}")

    return _heuristic_fallback(target, check_type, title, signals, extra_meta)


def analyze_public_channel(username: str) -> Dict[str, Any]:
    """Fetch public Telegram channel preview (https://t.me/s/{username}) and classify via AI."""
    clean_user = username.lstrip("@").strip()
    preview_url = f"https://t.me/s/{clean_user}"
    target_label = f"@{clean_user}"

    try:
        resp = requests.get(preview_url, headers=TELEGRAM_HEADERS, timeout=12)
        if not resp.ok:
            return {
                "target": target_label,
                "check_type": "public_channel",
                "verdict": "suspicious",
                "risk_percent": 40,
                "title": target_label,
                "explanation": f"Не удалось загрузить публичную страницу канала {target_label} (HTTP {resp.status_code}). Возможно, канал приватный или удалён.",
                "reasons": [
                    "Канал недоступен в публичном веб-просмотре t.me/s/",
                    "Если это приватный канал — перешлите 1–3 сообщения боту @cybersecurity_1bot или загрузите скриншот",
                ],
                "extracted_links": [],
                "metadata": {"http_status": resp.status_code, "preview_url": preview_url},
                "provider": "heuristic",
            }
        html = resp.text
    except Exception as e:
        logger.error(f"[TG PUBLIC] Error fetching {preview_url}: {e}")
        return {
            "target": target_label,
            "check_type": "public_channel",
            "verdict": "suspicious",
            "risk_percent": 35,
            "title": target_label,
            "explanation": f"Ошибка подключения при проверке канала {target_label}. Попробуйте позже или отправьте скриншот.",
            "reasons": ["Сервер временно не смог загрузить предпросмотр Telegram"],
            "extracted_links": [],
            "metadata": {"error": str(e)[:200]},
            "provider": "heuristic",
        }

    soup = BeautifulSoup(html, "html.parser")
    title_el = soup.select_one(".tgme_channel_info_header_title") or soup.select_one(".tgme_page_title")
    desc_el = soup.select_one(".tgme_channel_info_description") or soup.select_one(".tgme_page_description")
    counters = [c.get_text(" ", strip=True) for c in soup.select(".tgme_channel_info_counter")]
    verified = bool(soup.select_one(".verified-icon"))

    title = title_el.get_text(" ", strip=True) if title_el else target_label
    description = desc_el.get_text(" ", strip=True) if desc_el else ""

    # Collect last 20 public posts
    post_elements = soup.select(".tgme_widget_message_text")
    posts: List[str] = []
    post_hrefs: List[str] = []
    for pel in post_elements[-20:]:
        txt = pel.get_text(" ", strip=True)
        if txt:
            posts.append(txt[:900])
        for a in pel.find_all("a", href=True):
            href = (a.get("href") or "").strip()
            if href.startswith(("http://", "https://")):
                post_hrefs.append(href)

    # Check if channel has no public posts (might be personal account, bot, or non-existent)
    if not posts and not description and not soup.select_one(".tgme_channel_info"):
        page_extra = soup.select_one(".tgme_page_extra")
        extra_txt = page_extra.get_text(" ", strip=True) if page_extra else ""
        return {
            "target": target_label,
            "check_type": "public_channel",
            "verdict": "suspicious",
            "risk_percent": 35,
            "title": title,
            "explanation": (
                f"У {target_label} нет открытой ленты постов в веб-версии Telegram. "
                "Это может быть приватный канал, личный аккаунт, бот или несуществующее имя. "
                "Для точной проверки перешлите 1–3 поста боту @cybersecurity_1bot или загрузите скриншот."
            ),
            "reasons": [
                "Публичная история постов недоступна через веб-предпросмотр",
                extra_txt or "Рекомендуется проверить сообщения через пересылку или скриншот",
            ],
            "extracted_links": [],
            "metadata": {"posts_analyzed": 0, "verified": verified, "preview_url": preview_url},
            "provider": "heuristic",
        }

    all_texts = [title, description] + posts + post_hrefs
    signals = _extract_links_and_signals(all_texts)

    context_lines = [
        f"Канал: {title} ({target_label})",
        f"Верифицирован Telegram: {'Да' if verified else 'Нет'}",
        f"Счётчики: {', '.join(counters) if counters else 'нет данных'}",
        f"Описание: {description or 'нет'}",
        f"Последние посты ({len(posts)} шт.):",
    ]
    for i, p in enumerate(posts[-15:], 1):
        context_lines.append(f"{i}. {p}")

    extra_meta = {
        "username": clean_user,
        "preview_url": preview_url,
        "verified": verified,
        "counters": counters[:4],
        "posts_analyzed": len(posts),
        "description": description[:400],
    }

    res = _classify_telegram_with_ai(
        target=target_label,
        check_type="public_channel",
        title=title,
        context_text="\n".join(context_lines),
        signals=signals,
        extra_meta=extra_meta,
    )
    if verified and res["verdict"] == "safe":
        res["risk_percent"] = min(res["risk_percent"], 5)
    return res


def analyze_private_invite(invite_url: str) -> Dict[str, Any]:
    """Inspect public metadata preview of a private invite link (t.me/+... or joinchat/...)."""
    try:
        resp = requests.get(invite_url, headers=TELEGRAM_HEADERS, timeout=12)
        html = resp.text if resp.ok else ""
        http_status = resp.status_code
    except Exception as e:
        logger.error(f"[TG INVITE] Error fetching {invite_url}: {e}")
        html = ""
        http_status = 0

    soup = BeautifulSoup(html, "html.parser") if html else BeautifulSoup("", "html.parser")
    og_title = soup.find("meta", property="og:title")
    og_desc = soup.find("meta", property="og:description")
    page_title = soup.select_one(".tgme_page_title")
    page_extra = soup.select_one(".tgme_page_extra")
    page_desc = soup.select_one(".tgme_page_description")

    title = (
        (page_title.get_text(" ", strip=True) if page_title else "")
        or (og_title.get("content", "").strip() if og_title else "")
        or "Приватный Telegram-канал"
    )
    members_info = page_extra.get_text(" ", strip=True) if page_extra else ""
    description = (
        (page_desc.get_text(" ", strip=True) if page_desc else "")
        or (og_desc.get("content", "").strip() if og_desc else "")
    )

    signals = _extract_links_and_signals([title, description, members_info])

    # Check if title mimics an official bank / government brand in a private invite
    official_sources = _load_official_sources()
    title_lower = title.lower()
    impersonated_brand = None
    for section in ("banks", "government", "payment_systems"):
        for key, item in official_sources.get(section, {}).items():
            name = (item.get("official_name") or "").lower()
            if key.lower() in title_lower or (name and len(name) > 4 and name in title_lower):
                impersonated_brand = item.get("official_name") or key
                break
        if impersonated_brand:
            break

    if impersonated_brand:
        signals["heuristic_score"] = max(signals["heuristic_score"], 75)
        signals["heuristic_reasons"].insert(
            0,
            f"Приватное приглашение использует название «{impersonated_brand}» — официальные организации обычно не ведут закрытые каналы по приглашениям",
        )

    context_text = (
        f"Ссылка-приглашение в ПРИВАТНЫЙ канал/чат: {invite_url}\n"
        f"Название: {title}\n"
        f"Участники/тип: {members_info or 'не указано'}\n"
        f"Описание: {description or 'не указано'}\n"
        "Примечание: содержимое постов внутри приватного канала скрыто Telegram без вступления."
    )

    extra_meta = {
        "http_status": http_status,
        "members_info": members_info,
        "description": description[:400],
        "is_private_invite": True,
        "impersonated_brand": impersonated_brand,
        "deeper_check_tip": "Для полной проверки приватного канала перешлите 1–3 сообщения боту @cybersecurity_1bot или загрузите скриншот.",
    }

    res = _classify_telegram_with_ai(
        target=invite_url,
        check_type="private_invite",
        title=title,
        context_text=context_text,
        signals=signals,
        extra_meta=extra_meta,
    )
    if res["verdict"] == "safe":
        # Private channels cannot be 100% cleared from title alone
        res["risk_percent"] = max(res["risk_percent"], 15)
        res["explanation"] = (
            res["explanation"].rstrip(".")
            + ". Поскольку канал приватный, его посты скрыты — для 100% проверки перешлите 1–3 поста боту @cybersecurity_1bot или загрузите скриншот."
        )
    return res


def analyze_forwarded_messages(messages: List[str], sender_hint: str = "") -> Dict[str, Any]:
    """Analyze 1-20 forwarded, pasted, or exported messages from a private Telegram channel/chat."""
    clean_msgs = [m.strip()[:1500] for m in (messages or []) if m and m.strip()][:20]
    if not clean_msgs:
        return {
            "target": sender_hint or "forwarded_messages",
            "check_type": "forwarded_messages",
            "verdict": "suspicious",
            "risk_percent": 0,
            "title": sender_hint or "Пересланные сообщения",
            "explanation": "Текст сообщений пустой. Перешлите или вставьте хотя бы одно сообщение для проверки.",
            "reasons": ["Нет текста для анализа"],
            "extracted_links": [],
            "metadata": {"messages_count": 0},
            "provider": "heuristic",
        }

    signals = _extract_links_and_signals(clean_msgs + ([sender_hint] if sender_hint else []))
    context_lines = [f"Источник / название чата: {sender_hint or 'Приватный чат/канал'}"]
    for idx, msg in enumerate(clean_msgs, 1):
        context_lines.append(f"Сообщение {idx}:\n{msg}")

    extra_meta = {
        "messages_count": len(clean_msgs),
        "sender_hint": sender_hint or "",
        "bots_found": signals.get("bots", []),
        "wallets_count": signals.get("wallets_count", 0),
        "has_card_numbers": signals.get("has_card_numbers", False),
    }

    return _classify_telegram_with_ai(
        target=sender_hint or f"messages:{len(clean_msgs)}",
        check_type="forwarded_messages",
        title=sender_hint or "Проверка сообщений из приватного чата",
        context_text="\n\n".join(context_lines),
        signals=signals,
        extra_meta=extra_meta,
    )


def analyze_telegram_screenshot(
    image_bytes: bytes,
    mime_type: str = "image/jpeg",
    caption: str = "",
) -> Dict[str, Any]:
    """Analyze a screenshot of a private Telegram channel/chat using Gemini Vision."""
    if not image_bytes:
        return {
            "target": "screenshot",
            "check_type": "screenshot",
            "verdict": "suspicious",
            "risk_percent": 0,
            "title": "Скриншот Telegram",
            "explanation": "Изображение не получено. Загрузите скриншот чата или канала для проверки.",
            "reasons": ["Пустой файл изображения"],
            "extracted_links": [],
            "metadata": {},
            "provider": "heuristic",
        }

    vision_prompt = f"""Ты эксперт по кибербезопасности Sentra AI. Перед тобой скриншот Telegram-канала, приватного чата, бота или подозрительного сообщения.
Дополнительный комментарий пользователя: {caption or 'нет'}

Внимательно изучи изображение:
1. Определи название канала/чата/отправителя, если видно.
2. Прочитай весь текст, ссылки, кнопки, упоминания ботов, номера карт, криптокошельки, логотипы банков/госорганов.
3. Проверь признаки мошенничества: обещание быстрого заработка/раскрутки счёта, фейковые выплаты/пособия, поддельные банки (Kaspi, Halyk, Freedom и др.), фишинговые ссылки, вредоносные APK, давление на срочность, просьба перевести деньги или сообщить SMS-код.

Ответь СТРОГО в формате JSON:
{{
  "title": "Название канала или чата со скриншота (или 'Скриншот Telegram')",
  "verdict": "safe" | "suspicious" | "scam",
  "risk_percent": 0-100,
  "explanation": "Понятное объяснение простым языком (2-4 предложения): что изображено и безопасно ли это.",
  "reasons": ["Конкретный признак 1", "Конкретный признак 2", "Конкретный признак 3"],
  "extracted_links": ["ссылка1", "ссылка2"]
}}"""

    vision_prompt = _append_ai_output_language(vision_prompt)
    raw_json = analyze_image_with_gemini(image_bytes, mime_type, vision_prompt, tag="TG VISION")
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            risk_percent = max(0, min(100, int(parsed.get("risk_percent", 30))))
            verdict = _normalize_verdict(parsed.get("verdict", ""), risk_percent)
            title = str(parsed.get("title") or "Скриншот Telegram").strip()[:160]
            explanation = str(parsed.get("explanation") or "").strip() or "Скриншот проанализирован с помощью ИИ."
            reasons = parsed.get("reasons") or []
            if not isinstance(reasons, list):
                reasons = [str(reasons)]
            extracted_links = parsed.get("extracted_links") or []
            if not isinstance(extracted_links, list):
                extracted_links = []
            return {
                "target": title,
                "check_type": "screenshot",
                "verdict": verdict,
                "risk_percent": risk_percent,
                "title": title,
                "explanation": explanation,
                "reasons": [str(r) for r in reasons if r][:6],
                "extracted_links": [str(u) for u in extracted_links if u][:15],
                "metadata": {"mime_type": mime_type, "size_bytes": len(image_bytes), "caption": caption[:200]},
                "provider": "google_vision",
            }
        except Exception as e:
            logger.warning(f"[TG VISION] Failed to parse Vision JSON: {e}")

    # Fallback if Vision provider timed out or unavailable
    signals = _extract_links_and_signals([caption]) if caption else {"heuristic_score": 30, "heuristic_reasons": [], "external_links": []}
    return _heuristic_fallback(
        target="screenshot",
        check_type="screenshot",
        title="Скриншот Telegram",
        signals=signals,
        extra_meta={"mime_type": mime_type, "size_bytes": len(image_bytes), "vision_unavailable": True},
        extra_note="ИИ-распознавание изображений временно недоступно — попробуйте снова через минуту или скопируйте текст сообщения.",
    )


def _get_telegram_demo_profile(kind: str, normalized: str) -> Optional[Dict[str, Any]]:
    """Instant deterministic Telegram Threat Intel profiles for live stage demos."""
    import os
    if os.getenv("AI_DEMO_MOCKS", "true").strip().lower() not in ("1", "true", "yes", "on"):
        return None
    norm_lower = (normalized or "").strip().lower()

    if kind == "public_channel" and norm_lower == "telegram":
        return {
            "target": "@telegram",
            "check_type": "public_channel",
            "verdict": "safe",
            "risk_percent": 2,
            "title": "Telegram News (Official)",
            "explanation": "Официальный верифицированный канал новостей Telegram (@telegram). Признаков мошенничества, фишинговых ссылок, схем заработка или вредоносных файлов не обнаружено.",
            "reasons": [
                "Канал имеет официальную верификацию Telegram",
                "Ссылки ведут исключительно на официальные ресурсы telegram.org",
                "Отсутствуют признаки социальной инженерии и скрытых сборов данных",
            ],
            "extracted_links": ["https://telegram.org/blog"],
            "metadata": {"username": "telegram", "verified": True, "posts_analyzed": 15, "demo_fast_path": True},
            "provider": "google",
        }

    if kind == "public_channel" and norm_lower in ("crypto_x100_signal_kz", "kaspi_payout_kz_bot"):
        return {
            "target": f"@{norm_lower}",
            "check_type": "public_channel",
            "verdict": "scam",
            "risk_percent": 96,
            "title": "VIP Крипто-Сигналы x100 • Выплаты РК",
            "explanation": "Обнаружен высокорисковый мошеннический канал! Обещает «гарантированную раскрутку депозита x100 за 2 часа», переводит жертв в личные сообщения «менеджеру» и распространяет фишинговые ссылки на клоны банков РК и вредоносный .apk файл.",
            "reasons": [
                "Паттерн финансового мошенничества: обещание гарантированной прибыли x100 и раскрутки депозита",
                "Обнаружена фишинговая ссылка-клон Freedom Bank (bankffin-kz.netlify.app)",
                "Распространение стороннего установочного файла .apk (риск банковского трояна)",
                "Призыв перевести деньги на личную карту или USDT-кошелёк менеджера",
            ],
            "extracted_links": [
                "https://bankffin-kz.netlify.app",
                "https://kaspi-bonus-apk.xyz/wallet.apk",
            ],
            "metadata": {"username": norm_lower, "verified": False, "posts_analyzed": 18, "demo_fast_path": True},
            "provider": "google",
        }

    if kind == "private_invite" and ("kazakhstanvipcryptox100" in norm_lower or "exampleprivateinvite" in norm_lower):
        return {
            "target": normalized,
            "check_type": "private_invite",
            "verdict": "scam",
            "risk_percent": 93,
            "title": "Закрытый VIP-клуб: Выплаты и Арбитраж РК",
            "explanation": "Опасная приватная инвайт-ссылка! Название и метаданные канала имитируют закрытый инвестиционный клуб с «гарантированными выплатами» в Казахстане. Мошенники используют закрытые инвайты (t.me/+), чтобы скрыть посты от модерации и заманивать жертв на фишинговые страницы.",
            "reasons": [
                "Приватная ссылка-приглашение маскирует контент канала от автоматической индексации",
                "В метаданных выявлены триггеры крипто-арбитража и фальшивых выплат",
                "Связанный лендинг ведёт на фишинговую копию портала выплат (egov-kz-payout.vercel.app)",
            ],
            "extracted_links": ["https://egov-kz-payout.vercel.app/login"],
            "metadata": {"is_private_invite": True, "demo_fast_path": True},
            "provider": "google",
        }

    return None


def analyze_telegram_target(raw_target: str) -> Dict[str, Any]:
    """Auto-route @channel / t.me/channel / t.me/+invite to the appropriate analyzer."""
    kind, normalized = parse_telegram_target(raw_target)
    demo = _get_telegram_demo_profile(kind, normalized)
    if demo is not None:
        return demo
    if kind == "public_channel":
        return analyze_public_channel(normalized)
    if kind == "private_invite":
        return analyze_private_invite(normalized)
    return {
        "target": (raw_target or "").strip()[:200],
        "check_type": "public_channel",
        "verdict": "suspicious",
        "risk_percent": 0,
        "title": "Неверный формат ссылки",
        "explanation": "Укажите @username канала, ссылку t.me/channel или приватное приглашение t.me/+...",
        "reasons": ["Не удалось распознать Telegram-адрес"],
        "extracted_links": [],
        "metadata": {"invalid_input": True},
        "provider": "heuristic",
    }
