import asyncio
import io
import json
import logging
import os
import re
import secrets
import string
from datetime import datetime
from html import escape as html_escape
from typing import Any, Dict, List
from urllib.parse import quote

from dotenv import load_dotenv

load_dotenv()

import qrcode
import requests
from aiogram import Bot, Dispatcher, F, Router
from aiogram.enums import ChatType, ParseMode
from aiogram.filters import Command
from aiogram.types import BufferedInputFile, CallbackQuery, Message

from ai_analyzer import (
    _fetch_text,
    ai_verdict_is_dangerous,
    ai_verdict_is_safe,
    analyze_payment_with_ai,
    inspect_html_forms,
    sanitize_url_for_analysis,
)
from database import SessionLocal, create_tables
from models import FamilyAlert, FamilyLink, Incident, TelegramCheck
from payment_analyzer import analyze_payment_page
from telegram_analyzer import (
    analyze_forwarded_messages,
    analyze_telegram_screenshot,
    analyze_telegram_target,
    parse_telegram_target,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("globalguard-tg-bot")

router = Router()
SOC_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")


def _update_rules_domain(domain: str, list_key: str) -> None:
    """Add a domain to blacklist_domains or whitelist_domains in shared rules.json."""
    clean = (domain or "").strip().lower().removeprefix("www.")
    if not clean or "." not in clean:
        return
    try:
        data: Dict[str, Any] = {}
        if os.path.exists(RULES_PATH):
            with open(RULES_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
        target_list = list(data.get(list_key) or [])
        other_key = "whitelist_domains" if list_key == "blacklist_domains" else "blacklist_domains"
        other_list = [d for d in (data.get(other_key) or []) if d != clean]
        if clean not in target_list:
            target_list.append(clean)
        data[list_key] = target_list
        data[other_key] = other_list
        with open(RULES_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception as e:
        logger.warning(f"[BOT RULES] Failed updating {list_key} for {clean}: {e}")


def _generate_pairing_qr_png(payload: str) -> bytes:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=12,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#060B18", back_color="#FFFFFF")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _save_telegram_check(res: Dict[str, Any]) -> None:
    try:
        with SessionLocal() as db:
            row = TelegramCheck(
                target=str(res.get("target") or "")[:300],
                check_type=str(res.get("check_type") or "public_channel"),
                verdict=str(res.get("verdict") or "suspicious"),
                risk_percent=int(res.get("risk_percent", 0) or 0),
                title=str(res.get("title") or "")[:200],
                explanation=str(res.get("explanation") or ""),
                reasons=json.dumps(res.get("reasons") or [], ensure_ascii=False),
                extracted_links=json.dumps(res.get("extracted_links") or [], ensure_ascii=False),
                metadata_json=json.dumps(res.get("metadata") or {}, ensure_ascii=False),
                provider=str(res.get("provider") or "heuristic"),
                timestamp=datetime.now(),
            )
            db.add(row)
            db.commit()
    except Exception as e:
        logger.warning(f"[BOT DB] Failed to save TelegramCheck: {e}")


def _format_tg_result(res: Dict[str, Any]) -> str:
    verdict = (res.get("verdict") or "suspicious").lower()
    risk = int(res.get("risk_percent", 0) or 0)
    if verdict == "scam":
        badge = "🚨 <b>ОПАСНО / МОШЕННИЧЕСТВО</b>"
    elif verdict == "suspicious":
        badge = "⚠️ <b>ПОДОЗРИТЕЛЬНО</b>"
    else:
        badge = "✅ <b>БЕЗОПАСНО</b>"

    title = html_escape(str(res.get("title") or res.get("target") or "Результат проверки"))
    explanation = html_escape(str(res.get("explanation") or ""))
    reasons: List[str] = [str(r) for r in (res.get("reasons") or []) if r][:5]
    links: List[str] = [str(u) for u in (res.get("extracted_links") or []) if u][:5]

    lines = [
        f"{badge} (риск: <b>{risk}%</b>)",
        f"<b>Объект:</b> {title}",
        "",
        f"<b>ИИ-объяснение:</b>\n{explanation}",
    ]
    if reasons:
        lines.append("\n<b>Ключевые признаки:</b>")
        for r in reasons:
            lines.append(f"• {html_escape(r)}")
    if links:
        lines.append("\n<b>Найденные внешние ссылки:</b>")
        for u in links:
            lines.append(f"• <code>{html_escape(u[:120])}</code>")

    tip = (res.get("metadata") or {}).get("deeper_check_tip")
    if tip:
        lines.append(f"\n💡 <i>{html_escape(str(tip))}</i>")

    lines.append("\n🛡 <i>Sentra AI • Privacy-by-Design</i>")
    return "\n".join(lines)[:4000]


def _analyze_web_url_sync(raw_url: str) -> str:
    sanitized, host = sanitize_url_for_analysis(raw_url)
    if not sanitized or not host:
        return "⚠️ Не удалось распознать адрес сайта. Пример: <code>https://example.com</code>"

    html, _ = _fetch_text(sanitized, timeout=10)
    forms = inspect_html_forms(html)
    payment_res = analyze_payment_page(sanitized, html[:30000], {})
    ai_res = analyze_payment_with_ai(sanitized, html[:15000])

    verdict_raw = str(ai_res.get("verdict") or "")
    risk_percent = int(ai_res.get("risk_percent", int(payment_res.get("score", 0) * 100)) or 0)
    if ai_verdict_is_dangerous(verdict_raw) or risk_percent >= 70:
        badge = "🚨 <b>ОПАСНЫЙ САЙТ</b>"
        action = "block"
    elif ai_verdict_is_safe(verdict_raw) and risk_percent < 35:
        badge = "✅ <b>САЙТ БЕЗОПАСЕН</b>"
        action = "allow"
    else:
        badge = "⚠️ <b>БУДЬТЕ ОСТОРОЖНЫ</b>"
        action = "warn"

    try:
        with SessionLocal() as db:
            db.add(
                Incident(
                    url=sanitized,
                    action=action,
                    score=round(risk_percent / 100.0, 3),
                    reason=str(ai_res.get("explanation") or "")[:300],
                    timestamp=datetime.now(),
                )
            )
            db.commit()
    except Exception as e:
        logger.warning(f"[BOT DB] Failed to log incident: {e}")

    lines = [
        f"{badge} (риск: <b>{risk_percent}%</b>)",
        f"<b>Сайт:</b> <code>{html_escape(host)}</code>",
        "",
        f"<b>ИИ-объяснение:</b>\n{html_escape(str(ai_res.get('explanation') or ai_res.get('conclusion') or 'Анализ завершён.'))}",
    ]

    form_flags = []
    if forms.get("has_card_field"):
        form_flags.append("поля банковской карты/CVV")
    if forms.get("has_password_field"):
        form_flags.append("поля пароля")
    if forms.get("has_otp_sms_field"):
        form_flags.append("запрос SMS/OTP кода")
    if form_flags:
        lines.append(f"\n📝 <b>Обнаружены формы на странице:</b> {', '.join(form_flags)}")

    risks = ai_res.get("risks") or []
    if risks:
        lines.append("\n<b>Риски:</b>")
        for r in risks[:4]:
            lines.append(f"• {html_escape(str(r))}")

    lines.append("\n🛡 <i>Sentra AI</i>")
    return "\n".join(lines)[:4000]


def _is_soc_group(message: Message) -> bool:
    return bool(SOC_CHAT_ID and str(message.chat.id) == SOC_CHAT_ID)


@router.message(Command("start", "help"))
async def cmd_start(message: Message) -> None:
    if _is_soc_group(message) or message.chat.type != ChatType.PRIVATE:
        return
    text = (
        "🛡 <b>Sentra AI — Антифишинг, СМС-защита и Семейный щит</b>\n\n"
        "Что я умею:\n\n"
        "👨‍👩‍👧 <b>/family — Семейный щит (Guardian Mode)</b>\n"
        "Создайте QR-код для привязки телефона родителей. Если у мамы или бабушки сработает угроза (риск ≥ 80%, фейк-СМС 1414 или .APK), вы мгновенно получите тревогу сюда с кнопками управления!\n\n"
        "🇰🇿 <b>/komek [сұрақ] — Қазақша анти-алаяқ көмекші</b>\n"
        "Телефон алаяқтығынан сақтану бойынша қазақ тіліндегі жедел ЖИ-көмекші (мысалы: <code>/komek 1414-тен хабарласып код сұрады</code>).\n\n"
        "1️⃣ <b>Перешлите сообщение</b> из любого приватного канала или чата — проверю текст и ссылки.\n"
        "2️⃣ <b>Отправьте скриншот</b> — Локальный ИИ прочитает экран и найдёт обман.\n"
        "3️⃣ <b>Отправьте @канал или ссылку</b> (<code>@channel</code>, <code>t.me/+invite</code>, <code>https://...</code>).\n\n"
        "🔒 <i>Privacy-by-Design: мы не читаем личные переписки и пароли.</i>"
    )
    await message.answer(text, parse_mode=ParseMode.HTML)


@router.message(Command("komek", "kz"))
async def cmd_kz_komek(message: Message) -> None:
    """Kazakh-language AI assistant for protection against phone fraud."""
    if _is_soc_group(message) or message.chat.type != ChatType.PRIVATE:
        return
    raw = (message.text or "").strip()
    parts = raw.split(maxsplit=1)
    query = parts[1].strip() if len(parts) > 1 else ""
    if not query:
        await message.answer(
            "🇰🇿 <b>Sentra AI — Телефон алаяқтығынан қорғайтын қазақша көмекші</b>\n\n"
            "Маған күдікті қоңырау немесе хабарлама туралы жазыңыз:\n"
            "• <code>/komek Маған 1414-тен хабарласып SMS код сұрады</code>\n"
            "• <code>/komek Банк қызметкері AnyDesk орнат деді</code>\n"
            "• <code>/komek Туысың апатқа түсті деп ақша сұрады</code>\n\n"
            "🚨 Шұғыл көмек: <b>102</b> (Полиция) | <b>1414</b> (Ресми eGov)",
            parse_mode=ParseMode.HTML,
        )
        return

    wait_msg = await message.answer("🇰🇿 Талдап жатырмын (Локальный ИИ)...")
    try:
        api_base = os.getenv("INTERNAL_API_URL", "http://globalguard-backend:8000").rstrip("/")
        resp = await asyncio.to_thread(
            requests.post,
            f"{api_base}/v1/assistant/kz-fraud",
            json={"question": query},
            timeout=25,
        )
        data = resp.json()
        icon = "🚨" if data.get("is_fraud") else "✅"
        lines = [
            f"{icon} <b>{html_escape(str(data.get('verdict_title') or 'Нәтиже'))}</b>",
            f"📊 Қауіп деңгейі: <b>{data.get('risk_percent', 0)}%</b>",
            "",
            html_escape(str(data.get("answer_kk") or "")),
        ]
        steps = data.get("steps_kk") or []
        if steps:
            lines.append("\n<b>Не істеу керек:</b>")
            for idx, st in enumerate(steps[:4], 1):
                lines.append(f"{idx}. {html_escape(str(st))}")
        lines.append("\n📞 Шұғыл нөмірлер: <b>102</b> (Полиция) • <b>1414</b> (eGov)")
        await wait_msg.edit_text("\n".join(lines)[:4000], parse_mode=ParseMode.HTML)
    except Exception as e:
        logger.error(f"[BOT KZ KOMEK] Error: {e}", exc_info=True)
        await wait_msg.edit_text("⚠️ Қате орын алды. Күдікті қоңырау болса — тұтқаны қойып, 102 нөміріне хабарласыңыз.")


@router.message(Command("family"))
async def cmd_family(message: Message) -> None:
    """Generate a 1-tap QR pairing code for Guardian Mode (Family Shield)."""
    if _is_soc_group(message) or message.chat.type != ChatType.PRIVATE:
        return

    guardian_name = (message.from_user.full_name if message.from_user else None) or "Опекун"
    cmd_parts = (message.text or "").split(maxsplit=1)
    custom_member = cmd_parts[1].strip()[:60] if len(cmd_parts) > 1 and cmd_parts[1].strip() else "Близкий (Семья)"
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(6))

    try:
        with SessionLocal() as db:
            link = FamilyLink(
                pairing_code=code,
                guardian_chat_id=str(message.chat.id),
                guardian_name=guardian_name[:80],
                protected_name=custom_member,
                is_paired=0,
                created_at=datetime.now(),
            )
            db.add(link)
            db.commit()
    except Exception as e:
        logger.error(f"[FAMILY] Failed to create pairing code: {e}", exc_info=True)
        await message.answer("⚠️ Не удалось создать код Семейного щита. Попробуйте ещё раз.")
        return

    qr_payload = f"sentra://pair?code={code}&guardian={quote(guardian_name[:40])}"
    png_bytes = await asyncio.to_thread(_generate_pairing_qr_png, qr_payload)

    caption = (
        "🛡 <b>Семейный щит (Guardian Mode) — QR для привязки</b>\n\n"
        f"👤 Профиль: <b>{html_escape(custom_member)}</b>\n"
        f"🔑 Код привязки: <code>{code}</code>\n\n"
        "<b>Как подключить телефон близкого за 5 секунд:</b>\n"
        "1. Откройте <b>Sentra AI</b> на телефоне близкого.\n"
        "2. Нажмите <b>«Семейный щит» → «Привязать по QR-коду»</b>.\n"
        "3. Наведите камеру на этот QR-код (или введите код <code>" + code + "</code> вручную).\n\n"
        "⚡ Как только на устройстве сработает угроза (опасный сайт, фейк 1414 или .APK), тревога мгновенно придёт сюда с кнопками: <b>В ЧС / Пропустить / Жалоба в SOC</b>."
    )
    await message.answer_photo(
        photo=BufferedInputFile(png_bytes, filename=f"sentra_family_{code}.png"),
        caption=caption,
        parse_mode=ParseMode.HTML,
    )


@router.callback_query(
    F.data.startswith("fam_allow:") | F.data.startswith("fam_block:") | F.data.startswith("fam_soc:")
)
async def handle_family_decision(callback: CallbackQuery, bot: Bot) -> None:
    data = callback.data or ""
    action_key, _, raw_id = data.partition(":")
    try:
        alert_id = int(raw_id)
    except ValueError:
        await callback.answer("Некорректный ID тревоги", show_alert=True)
        return

    decision_text = ""
    member_phone = None
    member_name = "Близкий"
    target_label = ""
    soc_report_msg = None

    with SessionLocal() as db:
        alert = db.query(FamilyAlert).filter(FamilyAlert.id == alert_id).first()
        if not alert:
            await callback.answer("Тревога не найдена", show_alert=True)
            return
        link = db.query(FamilyLink).filter(FamilyLink.id == alert.family_link_id).first()
        if link:
            member_name = link.protected_name or member_name
            member_phone = link.protected_phone
        target_label = alert.domain or alert.target[:100]
        shared_hosts = {"youtube.com", "youtu.be", "t.me", "telegram.me", "vk.com", "instagram.com", "tiktok.com"}
        safe_domain = (alert.domain or "").lower().strip().removeprefix("www.")

        if action_key == "fam_allow":
            alert.decision = "allowed"
            db.commit()
            if safe_domain and safe_domain not in shared_hosts:
                _update_rules_domain(safe_domain, "whitelist_domains")
            decision_text = (
                f"✅ <b>ПРОПУЩЕНО ОПЕКУНОМ</b>\n"
                f"Ресурс <code>{html_escape(target_label)}</code> добавлен в Белый список — {html_escape(member_name)} может открыть его."
            )
        elif action_key == "fam_soc":
            alert.decision = "reported_soc"
            incident = Incident(
                url=alert.target or target_label,
                action="block",
                score=round(max(alert.risk_percent or 90, 85) / 100.0, 3),
                reason=f"Family Shield SOC Report ({member_name}): {(alert.summary or '')[:260]}",
                timestamp=datetime.now(),
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)
            if safe_domain and safe_domain not in shared_hosts:
                _update_rules_domain(safe_domain, "blacklist_domains")
            decision_text = (
                f"📡 <b>ЖАЛОБА #{incident.id} ОТПРАВЛЕНА В SENTRA SOC</b>\n"
                f"Ресурс <code>{html_escape(target_label)}</code> заблокирован в глобальном ЧС и зарегистрирован в консоли SOC (Web Workbench / Dashboard)."
            )
            soc_report_msg = (
                f"📡 <b>НОВАЯ ЖАЛОБА ИЗ FAMILY SHIELD (#{incident.id})</b>\n"
                f"👤 Устройство: <b>{html_escape(member_name)}</b>\n"
                f"🎯 Ресурс: <code>{html_escape(alert.target or target_label)}</code>\n"
                f"⚠️ Риск: <b>{alert.risk_percent}%</b>\n"
                f"📝 Детали: {html_escape((alert.summary or '')[:300])}"
            )
        else:
            alert.decision = "blocked"
            db.commit()
            if safe_domain and safe_domain not in shared_hosts:
                _update_rules_domain(safe_domain, "blacklist_domains")
            decision_text = (
                f"🚫 <b>ЗАБЛОКИРОВАНО И ДОБАВЛЕНО В ЧС</b>\n"
                f"Ресурс <code>{html_escape(target_label)}</code> внесён в постоянный чёрный список для всех устройств."
            )

    await callback.answer("Решение применено!", show_alert=False)
    if callback.message:
        orig_text = callback.message.html_text or ""
        try:
            await callback.message.edit_text(
                f"{orig_text}\n\n{decision_text}",
                parse_mode=ParseMode.HTML,
                reply_markup=None,
            )
        except Exception:
            await callback.message.answer(decision_text, parse_mode=ParseMode.HTML)

        if action_key == "fam_block":
            call_line = (
                f"📞 Позвоните близкому прямо сейчас: <b>{html_escape(member_phone)}</b>"
                if member_phone
                else f"📞 Рекомендуем сразу позвонить <b>{html_escape(member_name)}</b> и предупредить об опасности!"
            )
            await callback.message.answer(call_line, parse_mode=ParseMode.HTML)

    if soc_report_msg and SOC_CHAT_ID:
        try:
            await bot.send_message(chat_id=SOC_CHAT_ID, text=soc_report_msg, parse_mode=ParseMode.HTML)
        except Exception as e:
            logger.warning(f"[FAMILY SOC] Failed to forward to SOC_CHAT_ID: {e}")


@router.message(Command("check"))
async def cmd_check(message: Message) -> None:
    if _is_soc_group(message):
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2 or not parts[1].strip():
        await message.answer("Использование: <code>/check @channel</code> или <code>/check https://site.com</code>", parse_mode=ParseMode.HTML)
        return
    await _handle_text_target(message, parts[1].strip())


@router.message(F.chat.type == ChatType.PRIVATE, F.photo)
async def handle_private_photo(message: Message, bot: Bot) -> None:
    wait_msg = await message.answer("🔍 Анализирую скриншот с помощью Локального ИИ...")
    try:
        photo = message.photo[-1]
        buf = io.BytesIO()
        await bot.download(photo, destination=buf)
        image_bytes = buf.getvalue()
        caption = (message.caption or "").strip()
        res = await asyncio.to_thread(analyze_telegram_screenshot, image_bytes, "image/jpeg", caption)
        await asyncio.to_thread(_save_telegram_check, res)
        await wait_msg.edit_text(_format_tg_result(res), parse_mode=ParseMode.HTML)
    except Exception as e:
        logger.error(f"[BOT PHOTO] Error: {e}", exc_info=True)
        await wait_msg.edit_text("⚠️ Не удалось обработать скриншот. Попробуйте отправить другое изображение.")


@router.message(F.chat.type == ChatType.PRIVATE, F.forward_origin)
async def handle_forwarded_message(message: Message) -> None:
    text = (message.text or message.caption or "").strip()
    if not text:
        await message.answer("Пересланное сообщение не содержит текста. Если это картинка — отправьте её как фото/скриншот.")
        return

    sender_hint = "Приватный канал / чат"
    origin = message.forward_origin
    if origin is not None:
        if hasattr(origin, "chat") and origin.chat is not None:
            sender_hint = getattr(origin.chat, "title", None) or getattr(origin.chat, "username", None) or sender_hint
        elif hasattr(origin, "sender_user_name") and origin.sender_user_name:
            sender_hint = origin.sender_user_name
        elif hasattr(origin, "sender_user") and origin.sender_user is not None:
            sender_hint = origin.sender_user.full_name or sender_hint

    wait_msg = await message.answer("🔍 Проверяю пересланное сообщение с помощью ИИ...")
    try:
        res = await asyncio.to_thread(analyze_forwarded_messages, [text], str(sender_hint))
        await asyncio.to_thread(_save_telegram_check, res)
        await wait_msg.edit_text(_format_tg_result(res), parse_mode=ParseMode.HTML)
    except Exception as e:
        logger.error(f"[BOT FORWARD] Error: {e}", exc_info=True)
        await wait_msg.edit_text("⚠️ Ошибка при проверке сообщения. Попробуйте ещё раз.")


async def _handle_text_target(message: Message, raw_text: str) -> None:
    tg_kind, _ = parse_telegram_target(raw_text)
    if tg_kind in ("public_channel", "private_invite"):
        wait_msg = await message.answer("🔍 Анализирую Telegram-канал с помощью ИИ...")
        try:
            res = await asyncio.to_thread(analyze_telegram_target, raw_text)
            await asyncio.to_thread(_save_telegram_check, res)
            await wait_msg.edit_text(_format_tg_result(res), parse_mode=ParseMode.HTML)
        except Exception as e:
            logger.error(f"[BOT TG CHECK] Error: {e}", exc_info=True)
            await wait_msg.edit_text("⚠️ Ошибка при анализе Telegram-канала.")
        return

    urls = URL_EXTRACT_RE.findall(raw_text)
    if urls and len(raw_text.split()) <= 3:
        wait_msg = await message.answer("🔍 Проверяю сайт и формы на странице с помощью ИИ...")
        try:
            reply = await asyncio.to_thread(_analyze_web_url_sync, urls[0])
            await wait_msg.edit_text(reply, parse_mode=ParseMode.HTML)
        except Exception as e:
            logger.error(f"[BOT URL CHECK] Error: {e}", exc_info=True)
            await wait_msg.edit_text("⚠️ Ошибка при проверке сайта.")
        return

    wait_msg = await message.answer("🔍 Проверяю текст сообщения на признаки мошенничества...")
    try:
        res = await asyncio.to_thread(analyze_forwarded_messages, [raw_text], "Вставленный текст")
        await asyncio.to_thread(_save_telegram_check, res)
        await wait_msg.edit_text(_format_tg_result(res), parse_mode=ParseMode.HTML)
    except Exception as e:
        logger.error(f"[BOT TEXT CHECK] Error: {e}", exc_info=True)
        await wait_msg.edit_text("⚠️ Ошибка при проверке текста.")


@router.message(F.chat.type == ChatType.PRIVATE, F.text)
async def handle_private_text(message: Message) -> None:
    raw_text = (message.text or "").strip()
    if not raw_text:
        return
    await _handle_text_target(message, raw_text)


async def main() -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        logger.error("TELEGRAM_BOT_TOKEN is not set. Exiting bot worker.")
        return
    create_tables()
    bot = Bot(token=token)
    dp = Dispatcher()
    dp.include_router(router)
    logger.info("Starting Sentra AI Telegram bot polling (@cybersecurity_1bot)...")
    await bot.delete_webhook(drop_pending_updates=False)
    await dp.start_polling(bot, allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    asyncio.run(main())
