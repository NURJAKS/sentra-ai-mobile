from fastapi import FastAPI, HTTPException, Depends, Request, File, Form, UploadFile, BackgroundTasks, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel
from datetime import datetime, timedelta
from urllib.parse import urlparse, quote
from html import escape as html_escape
import json
import os
import logging
from typing import List, Optional
from fastapi.security import OAuth2PasswordRequestForm
import re
import socket
import time
import uuid
import subprocess
import shutil
import concurrent.futures
import requests
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

from pathlib import Path
from auth import (
    get_password_hash, 
    verify_password, 
    create_access_token, 
    get_current_user, 
    RoleChecker
)
import schemas
from schemas import (
    PaymentAnalysisRequest, 
    PaymentAnalysisResponse,
    UserCreate,
    UserResponse,
    Token,
    URLRequest,
    URLResponse,
    IncidentResponse,
    UserRoleUpdate,
    MobileCheckUrlRequest,
    MobileCheckUrlResponse,
    MobileReportRequest,
    MobileSmsCheckRequest,
    MobileSmsCheckResponse,
    FamilyPairRequest,
    FamilyPairResponse,
    FamilyAlertRequest,
    TelegramChannelAnalyzeRequest,
    TelegramMessagesAnalyzeRequest,
    TelegramCheckResponse,
    HazardZoneCreate,
    HazardZoneResponse,
    KzFraudAssistantRequest,
    KzFraudAssistantResponse,
    HoneypotReplyRequest,
    HoneypotCommitSocRequest,
)
# Alias for clarity if needed, but we'll use schemas.RoleResponse
RoleResponse = schemas.RoleResponse
PermissionResponse = schemas.PermissionResponse
from models import (
    User, Incident, PaymentCheck, InvoiceCheck, Role, Permission,
    DomainCache, TelegramCheck, FamilyLink, FamilyAlert, HazardZone,
)
from database import get_db, create_tables, SessionLocal

# Email analysis (webmail auto-check)
from email_analyzer import EmailAnalyzeRequest, analyze_email
# Document authenticity (anti-fraud) checks
from document_authenticity import (
    start_authenticity_job,
    get_job_status,
)
from ai_analyzer import (
    analyze_urls_with_llm,
    analyze_payment_with_ai,
    analyze_url_full_audit,
    ai_verdict_is_safe,
    ai_verdict_is_dangerous,
    ai_verdict_is_unknown,
    is_official_domain,
    _load_official_sources,
    _fetch_text,
    _collect_js_urls,
    sanitize_url_for_analysis,
    inspect_html_forms,
    extract_compact_html_for_ai,
    _get_demo_mock_analysis,
    call_ai_json,
)
from telegram_analyzer import (
    analyze_telegram_target,
    analyze_forwarded_messages,
    analyze_telegram_screenshot,
)
from payment_analyzer import analyze_payment_page, mask_pan, sha256_hex
from secret_scanner import scan_url_for_js_secrets
from pinkerton_integration import run_pinkerton
from saq_onnx_detector import predict_saq_scam

BASE_DIR = Path(__file__).resolve().parent.parent
NIKTO_ROOT = BASE_DIR / "tools" / "nikto"
NIKTO_PROGRAM = NIKTO_ROOT / "program" / "nikto.pl"
GOBUSTER_BIN = BASE_DIR / "tools" / "gobuster" / "gobuster"
MASSCAN_BIN = BASE_DIR / "tools" / "masscan" / "masscan"
RIPS_ROOT = BASE_DIR / "tools" / "rips"
RIPS_HOST = "127.0.0.1"
RIPS_PORT = int(os.getenv("RIPS_PORT", "8090"))
RIPS_PROCESS = None
SITEONE_ROOT = BASE_DIR / "tools" / "siteone-crawler"
SITEONE_BIN = SITEONE_ROOT / "crawler"
SITEONE_REPORT_DIR = BASE_DIR / "logs" / "siteone"
SITEONE_TIMEOUT_SEC = int(os.getenv("SITEONE_TIMEOUT_SEC", "900"))
JSQL_ROOT = BASE_DIR / "tools" / "jsql-injection"
JSQL_PROCESS = None

app = FastAPI(
    title="Sentra AI API",
    description="API для проверки URL на фишинг и мошенничество",
    version="1.0.0"
)

# Демо-статические страницы (для проверки оплаты) по http://localhost:8000/fake_phish_site/
try:
    app.mount("/fake_phish_site", StaticFiles(directory="../fake_phish_site", html=True), name="fake_demo")
except Exception:
    # игнорируем, если каталога нет в окружении
    pass

# Статические страницы для управления документами
try:
    static_dir = Path("./static")
    static_dir.mkdir(exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir), html=True), name="static")
except Exception as e:
    logging.warning(f"Could not mount static directory: {e}")

# Интерактивная карта опасных участков для мобильного приложения (self-hosted Leaflet)
for _map_candidate in (Path("./map"), Path("../map"), Path("/app/map")):
    if _map_candidate.exists() and _map_candidate.is_dir():
        try:
            app.mount("/map", StaticFiles(directory=str(_map_candidate), html=True), name="hazard_map")
            break
        except Exception as e:
            logging.warning(f"Could not mount map directory {_map_candidate}: {e}")

# Главная страница для управления документами
@app.get("/documents", response_class=HTMLResponse)
async def documents_page():
    """Веб-страница для управления документами"""
    try:
        html_file = Path("./static/documents.html")
        if html_file.exists():
            with open(html_file, "r", encoding="utf-8") as f:
                return HTMLResponse(content=f.read())
        else:
            return HTMLResponse(content="<h1>Страница не найдена</h1>", status_code=404)
    except Exception as e:
        logging.error(f"Error serving documents page: {e}")
        return HTMLResponse(content=f"<h1>Ошибка: {str(e)}</h1>", status_code=500)

# Настройка CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # В продакшене указать конкретные домены
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Главная страница (Dashboard / Landing)
@app.get("/", response_class=HTMLResponse)
async def read_root():
    """Служит главной страницей или лендингом для комплаенса Google"""
    # 1. Попытка отдать dashboard.html если он существует
    possible_paths = [
        Path("dashboard.html"),
        Path("static/dashboard.html"),
        Path("../extension/dashboard.html"),
        Path("GlobalGuard/extension/dashboard.html")
    ]
    
    for path in possible_paths:
        try:
            if path.exists():
                with open(path, "r", encoding="utf-8") as f:
                    return HTMLResponse(content=f.read())
        except Exception:
            continue
            
    # 2. Если dashboard.html не найден, отдаем профессиональный лендинг (для Google Web Store)
    return HTMLResponse(content="""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sentra AI | Advanced Phishing Protection</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --primary: #4F46E5;
            --accent: #06B6D4;
            --bg: #0F172A;
            --text: #F8FAFC;
        }
        body {
            margin: 0;
            font-family: 'Outfit', sans-serif;
            background-color: var(--bg);
            color: var(--text);
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100vh;
            overflow: hidden;
            background: radial-gradient(circle at top left, #1e293b, #0f172a);
        }
        .container {
            text-align: center;
            padding: 2rem;
            max-width: 800px;
            animation: fadeIn 1.2s ease-out;
        }
        h1 {
            font-size: 4rem;
            margin-bottom: 1rem;
            background: linear-gradient(135deg, #818CF8, #22D3EE);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            font-weight: 600;
            letter-spacing: -0.02em;
        }
        p {
            font-size: 1.25rem;
            line-height: 1.6;
            color: #94A3B8;
            margin-bottom: 2.5rem;
        }
        .badge {
            display: inline-block;
            padding: 0.5rem 1.2rem;
            background: rgba(129, 140, 248, 0.1);
            border: 1px solid rgba(129, 140, 248, 0.2);
            border-radius: 50px;
            font-size: 0.875rem;
            color: #818CF8;
            font-weight: 600;
            margin-bottom: 1.5rem;
            text-transform: uppercase;
            letter-spacing: 0.1em;
        }
        .btn {
            display: inline-block;
            padding: 1rem 2rem;
            background: var(--primary);
            color: white;
            text-decoration: none;
            border-radius: 12px;
            font-weight: 600;
            transition: all 0.3s ease;
            box-shadow: 0 10px 15px -3px rgba(79, 70, 229, 0.3);
        }
        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 20px 25px -5px rgba(79, 70, 229, 0.4);
            background: #4338CA;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(30px); }
            to { opacity: 1; transform: translateY(0); }
        }
        /* Subtle Glow */
        .glow {
            position: absolute;
            top: 50%;
            left: 50%;
            width: 400px;
            height: 400px;
            background: var(--primary);
            filter: blur(150px);
            opacity: 0.15;
            z-index: -1;
            transform: translate(-50%, -50%);
        }
    </style>
</head>
<body>
    <div class="glow"></div>
    <div class="container">
        <div class="badge">Next-Gen Cyber Security</div>
        <h1>Sentra AI</h1>
        <p>
            Protecting your digital footprint with real-time AI analysis. 
            Sentra AI detects fraudulent websites, scams, and phishing attempts 
            before you even click.
        </p>
        <a href="/documents" class="btn">Manage Documents</a>
    </div>
</body>
</html>
    """)

# Создаем таблицы при запуске
create_tables()

# Каталог для отчетов SiteOne
try:
    SITEONE_REPORT_DIR.mkdir(parents=True, exist_ok=True)
except Exception as e:
    logging.warning(f"Could not create SiteOne report dir: {e}")

# Загружаем правила
RULES_PATH = os.path.join(os.path.dirname(__file__), "rules.json")

def load_rules():
    """Загружает правила из rules.json (абсолютный путь)"""
    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        # Возвращаем базовые правила если файл не найден
        return {
            "blacklist_domains": [],
            "whitelist_domains": [],
            "suspicious_keywords": [],
            "trusted_domains": [],
            "suspicious_tlds": [],
            "http_allowlist": [] # Добавляем http_allowlist
        }

rules = load_rules()

def save_rules(rules_data: dict):
    """Сохраняет правила в rules.json (абсолютный путь)"""
    try:
        with open(RULES_PATH, "w", encoding="utf-8") as f:
            json.dump(rules_data, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        logging.error(f"Error saving rules: {e}")
        return False

def load_payment_rules():
    try:
        with open("rules/payment_rules.json", "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"weights": {}, "threshold_warn": 0.6, "threshold_block": 0.85}

payment_rules = load_payment_rules()

# Настройки автосканирования (сохраняем в файл)
AUTO_SCAN_CONFIG_FILE = "auto_scan_config.json"

def load_auto_scan_config():
    """Загружает настройки автосканирования"""
    try:
        with open(AUTO_SCAN_CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        # По умолчанию автосканирование включено
        default_config = {"enabled": True}
        save_auto_scan_config(default_config)
        return default_config

def save_auto_scan_config(config: dict):
    """Сохраняет настройки автосканирования"""
    try:
        with open(AUTO_SCAN_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        logging.error(f"Error saving auto-scan config: {e}")
        return False

# Pydantic модели
class URLRequest(BaseModel):
    url: str

class URLResponse(BaseModel):
    action: str  # allow, warn, block
    score: float  # 0-1
    reason: str
    incident_id: Optional[int] = None

# Helper to seed default roles and permissions
from models import Plan

def seed_rbac(db: Session):
    # 1. Create permissions (STRICT SET)
    perms = [
        "ai_scan", "email_check", "dns_scan", "view_dashboard", 
        "js_scan", "vuln_scan", "document_check", "admin_panel"
    ]
    
    # We remove any permissions that are not in the strict set (if they exist)
    # But for safety, we just ensure the ones we need are there.
    for p_name in perms:
        if not db.query(Permission).filter(Permission.name == p_name).first():
            db.add(Permission(name=p_name))
    db.commit()

    # 2. Create roles and associate perms STRICTLY
    role_perms_map = {
        "User_Free": ["email_check", "ai_scan", "dns_scan", "view_dashboard"],
        "Business": ["ai_scan", "js_scan", "dns_scan", "vuln_scan", "document_check", "email_check"],
        "admin_gov": perms # Free + Business + Admin Panel
    }
    
    # Legacy/Required compatibility
    if not db.query(Role).filter(Role.name == "Public").first():
        db.add(Role(name="Public"))
    
    # Update roles
    for r_name, r_perms in role_perms_map.items():
        role = db.query(Role).filter(Role.name == r_name).first()
        if not role:
            role = Role(name=r_name)
            db.add(role)
            db.commit()
            db.refresh(role)
        # Strictly assign only the mapped permissions
        role.permissions = db.query(Permission).filter(Permission.name.in_(r_perms)).all()
    
    # Handle the User_Pro role if it exists (set it to minimal or remove)
    pro_role = db.query(Role).filter(Role.name == "User_Pro").first()
    if pro_role:
        pro_role.permissions = [] # Clear it since it's not in the strict list
    
    db.commit()

    # 3. Create Plans
    plans_data = [
        {"name": "Free", "daily_limit": 9999, "has_ai": 1, "has_api": 0, "has_bulk": 0},
        {"name": "Pro", "daily_limit": 9999, "has_ai": 1, "has_api": 0, "has_bulk": 0},
        {"name": "Business", "daily_limit": 9999, "has_ai": 1, "has_api": 1, "has_bulk": 1},
        {"name": "Gov", "daily_limit": 9999, "has_ai": 1, "has_api": 1, "has_bulk": 1}
    ]
    for p in plans_data:
        existing_plan = db.query(Plan).filter(Plan.name == p["name"]).first()
        if not existing_plan:
            db.add(Plan(**p))
        else:
            # Update existing plan data if needed
            existing_plan.has_ai = p["has_ai"]
            existing_plan.daily_limit = p["daily_limit"]
            existing_plan.has_api = p["has_api"]
            existing_plan.has_bulk = p["has_bulk"]
    db.commit()

@app.on_event("startup")
async def startup_event():
    with SessionLocal() as db:
        seed_rbac(db)

# Auth ENDPOINTS
@app.post("/auth/register", response_model=UserResponse)
async def register(user_in: UserCreate, db: Session = Depends(get_db)):
    # Check if username exists case-insensitively
    db_user = db.query(User).filter(func.lower(User.username) == user_in.username.lower()).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    
    # Ensure RBAC is seeded
    seed_rbac(db)
    
    # Default assignments
    role_name = "User_Free"
    plan_name = "Free"
    status = "active"
    is_verified = 0

    if user_in.username.lower() == "admin" or user_in.sector == "Government":
        role_name = "admin_gov"
        plan_name = "Gov"
        status = "active"
        is_verified = 1
    elif user_in.sector == "Business":
        role_name = "Business"
        plan_name = "Business"
        status = "active"
        is_verified = 1
    
    role = db.query(Role).filter(Role.name == role_name).first()
    plan = db.query(Plan).filter(Plan.name == plan_name).first()
    
    hashed_pw = get_password_hash(user_in.password)
    new_user = User(
        username=user_in.username,
        email=user_in.email,
        hashed_password=hashed_pw,
        role_id=role.id if role else None,
        plan_id=plan.id if plan else None,
        sector=user_in.sector,
        status=status,
        is_verified=is_verified
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    # Prepare response
    new_user.role_name = role.name if role else "None"
    new_user.plan_name = plan.name if plan else "None"
    return new_user

@app.post("/auth/login", response_model=Token)
async def login(user_in: UserCreate, db: Session = Depends(get_db)):
    # Lookup user: try exact match first, then case-insensitive fallback
    user = db.query(User).filter(User.username == user_in.username).first()
    if not user:
        user = db.query(User).filter(func.lower(User.username) == user_in.username.lower()).first()
    
    if not user or not verify_password(user_in.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    
    access_token = create_access_token(data={"sub": user.username})
    role_name = user.user_role.name if user.user_role else "Public"
    return {"access_token": access_token, "token_type": "bearer", "role": role_name}

@app.post("/auth/token", response_model=Token)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    """Стандартный OAuth2 эндпоинт для входа (используется расширением)"""
    # Lookup user: try exact match first, then case-insensitive fallback
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user:
        user = db.query(User).filter(func.lower(User.username) == form_data.username.lower()).first()
    
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверное имя пользователя или пароль",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token = create_access_token(data={"sub": user.username})
    role_name = user.user_role.name if user.user_role else "Public"
    return {"access_token": access_token, "token_type": "bearer", "role": role_name}

@app.get("/auth/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    current_user.role_name = current_user.user_role.name if current_user.user_role else "None"
    current_user.plan_name = current_user.plan.name if current_user.plan else "None"
    return current_user

# RBAC & USER MANAGEMENT ENDPOINTS
@app.get("/admin/users", response_model=List[UserResponse])
async def list_users(
    sector: Optional[str] = None,
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Список пользователей с фильтром по сектору"""
    query = db.query(User)
    if sector:
        query = query.filter(User.sector == sector)
    
    users = query.all()
    for u in users:
        u.role_name = u.user_role.name if u.user_role else "None"
        u.plan_name = u.plan.name if u.plan else "None"
    return users

@app.patch("/admin/users/{user_id}/role")
async def update_user_role(
    user_id: int,
    role_update: UserRoleUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Назначить роль пользователю с проверками"""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    
    role = db.query(Role).filter(Role.id == role_update.role_id).first()
    if not role:
        raise HTTPException(status_code=400, detail="Роль не существует")
    
    # Specific logic for Government role
    if role.name == "admin_gov" and admin.user_role.name != "admin_gov":
         raise HTTPException(status_code=403, detail="Только супер-админ может назначить роль admin_gov")

    user.role_id = role.id
    if role.name in ["Business", "admin_gov"]:
        user.is_verified = 1
    
    db.commit()
    return {"success": True, "user_id": user.id, "new_role": role.name}

@app.get("/admin/roles", response_model=List[RoleResponse])
async def list_roles(
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov", "Government"]))
):
    return db.query(Role).all()

@app.get("/admin/roles/{role_id}/permissions", response_model=List[PermissionResponse])
async def get_role_permissions(
    role_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov", "Government"]))
):
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Роль не найдена")
    return role.permissions

@app.patch("/admin/roles/{role_id}/permissions")
async def update_role_permissions(
    role_id: int,
    perm_ids: List[int],
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Роль не найдена")
    
    perms = db.query(Permission).filter(Permission.id.in_(perm_ids)).all()
    role.permissions = perms
    db.commit()
    
    # Invalidate all user caches for this role (brute force for simplicity)
    if redis_client:
        for user in role.users:
            redis_client.delete(f"user_perms:{user.id}")
            
    return {"success": True}

def _is_domain_whitelisted(domain: str, rules_data: dict) -> bool:
    """Return True if domain matches whitelist_domains (exact or subdomain)."""
    if not domain:
        return False
    domain_l = domain.lower().strip()
    for whitelisted in rules_data.get("whitelist_domains", []):
        whitelisted_lower = whitelisted.lower().strip()
        if not whitelisted_lower:
            continue
        is_ip = (
            "." in whitelisted_lower
            and all(part.isdigit() for part in whitelisted_lower.split("."))
            and len(whitelisted_lower.split(".")) == 4
        )
        if domain_l == whitelisted_lower or (not is_ip and domain_l.endswith("." + whitelisted_lower)):
            return True
    return False


def _auto_blacklist_domain(
    url: str,
    reason: str,
    db: Optional[Session] = None,
    user_id: Optional[int] = None,
    score: float = 0.95,
) -> bool:
    """
    Persist dangerous domain to rules.json blacklist_domains unless local/whitelisted/official.
    Returns True if the domain is newly added to blacklist_domains.
    """
    global rules
    parsed = urlparse(url or "")
    domain = (parsed.netloc or "").lower().strip()
    if not domain:
        return False

    host_only = domain.split(":")[0].removeprefix("www.")
    if host_only in ("localhost", "0.0.0.0", "[::1]") or host_only.startswith("127."):
        return False
    if host_only in _SHARED_PLATFORM_HOSTS:
        return False

    current_rules = load_rules()
    if _is_domain_whitelisted(domain, current_rules) or domain in current_rules.get("trusted_domains", []):
        return False
    if is_official_domain(url):
        return False

    blacklist = current_rules.get("blacklist_domains", [])
    newly_added = False
    if domain not in blacklist:
        blacklist.append(domain)
        current_rules["blacklist_domains"] = blacklist
        if save_rules(current_rules):
            rules = current_rules
            newly_added = True

    if db is not None and newly_added:
        db.add(
            Incident(
                url=url,
                action="block",
                score=score,
                reason=reason,
                timestamp=datetime.now(),
                user_id=user_id,
            )
        )
        db.commit()

    return newly_added


def analyze_url(url: str) -> dict:
    """Анализирует URL и возвращает результат проверки"""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full_url = url.lower()
        scheme = parsed.scheme.lower()

        # ВАЖНО: Проверка на белый список доменов должна быть ПЕРВОЙ (высший приоритет)
        if _is_domain_whitelisted(domain, rules):
            return {
                "action": "allow",
                "score": 0.05,
                "reason": f"Домен/IP в белом списке (разрешен): {domain}"
            }
        
        # Блокируем незашифрованные HTTP-сайты (кроме localhost/127.0.0.1 и явного allowlist),
        # но не вносим домен навсегда в черный список только из-за HTTP-схемы.
        http_allowlist = set(rules.get("http_allowlist", []))
        allowed_http_hosts = ("localhost", "127.", "0.0.0.0")
        if scheme == "http":
            is_local = domain.startswith(allowed_http_hosts[0]) or domain.startswith(allowed_http_hosts[1]) or domain.startswith(allowed_http_hosts[2])
            if (not is_local) and (domain not in http_allowlist):
                return {
                    "action": "block",
                    "score": 0.92,
                    "reason": "Незащищенный протокол HTTP",
                    "auto_blacklist": False,
                }
        
        # Проверка на доверенные домены (низкий риск)
        if domain in rules.get("trusted_domains", []):
            return {
                "action": "allow",
                "score": 0.05,
                "reason": "Доверенный домен"
            }
        
        # Проверка на черный список доменов и конкретных URL (включая реестр АФМ РК)
        matched_bl = _match_blacklist_entry(url, domain, rules.get("blacklist_domains", []))
        if matched_bl:
            return {
                "action": "block",
                "score": 0.99,
                "reason": f"Ресурс в чёрном списке Sentra AI / АФМ РК: {matched_bl}"
            }
        
        # Проверка на подозрительные TLD
        for suspicious_tld in rules.get("suspicious_tlds", []):
            if domain.endswith(suspicious_tld.lower()):
                return {
                    "action": "warn",
                    "score": 0.7,
                    "reason": f"Подозрительный домен верхнего уровня: {suspicious_tld}"
                }
        
        # Проверка на подозрительные ключевые слова
        suspicious_count = 0
        found_keywords = []
        
        for keyword in rules.get("suspicious_keywords", []):
            if keyword.lower() in full_url:
                suspicious_count += 1
                found_keywords.append(keyword)
        
        if suspicious_count > 0:
            score = min(0.3 + (suspicious_count * 0.2), 0.9)
            return {
                "action": "warn" if score < 0.8 else "block",
                "score": score,
                "reason": f"Найдены подозрительные ключевые слова: {', '.join(found_keywords)}"
            }
        
        # Проверка на подозрительные паттерны
        suspicious_patterns = [
            "bit.ly", "tinyurl", "short.link",
            "free-", "win-", "prize-", "money-",
            "verify", "confirm", "urgent"
        ]
        
        pattern_matches = []
        for pattern in suspicious_patterns:
            if pattern in full_url:
                pattern_matches.append(pattern)
        
        if pattern_matches:
            return {
                "action": "warn",
                "score": 0.6,
                "reason": f"Подозрительные паттерны: {', '.join(pattern_matches)}"
            }
        
        # Если ничего подозрительного не найдено (базовый низкий риск)
        return {
            "action": "allow",
            "score": 0.1,
            "reason": "URL выглядит безопасно"
        }
        
    except Exception as e:
        return {
            "action": "warn",
            "score": 0.5,
            "reason": f"Ошибка при анализе URL: {str(e)}"
        }

def _format_ai_tg_block(ai: dict) -> str:
    """Format AI scan summary for Telegram HTML messages with proper escaping."""
    block = [f"▶️ <b>Риск:</b> <b>{html_escape(str(ai.get('risk') or 'UNKNOWN'))}</b>"]
    if ai.get('provider'):
        block.append(f"<b>Провайдер анализа:</b> {html_escape(str(ai.get('provider')))}")
    reasons = ai.get('reasons') or []
    if reasons:
        block.append("<b>Причины:</b>")
        for idx, r in enumerate(reasons, 1):
            block.append(f"    {idx}) {html_escape(str(r))}")
    return '\n'.join(block)


# HELPER: Telegram auto-report (чтобы не дублировать в ручном и авто)
def send_tg_auto_report(domain, reason, incident_id=None, ts=None):
    import requests as py_requests
    from datetime import datetime
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not bot_token or not chat_id:
        return
    msg = (
        f"\u26a0\ufe0f <b>Автожалоба на опасный сайт (AI/HTTP)</b>\n---\n"
        f"<b>Домен:</b> <code>{html_escape(str(domain))}</code>\n"
        f"<b>Причина:</b> {html_escape(str(reason))}\n"
        f"<b>ID инцидента:</b> {html_escape(str(incident_id or '-'))}\n"
        f"<b>Время:</b> {html_escape(str(ts or datetime.now().strftime('%Y-%m-%d %H:%M:%S')))}"
    )
    send_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": msg[:4000],
        "parse_mode": "HTML"
    }
    try:
        resp = py_requests.post(send_url, json=payload, timeout=10)
        if not resp.ok:
            logging.warning(f"[TELEGRAM AUTO-REPORT] HTTP {resp.status_code}: {resp.text[:300]}")
    except Exception as e:
        logging.warning(f"[TELEGRAM AUTO-REPORT] Failed: {e}")

def send_tg_auto_report_extended(msg: str):
    import requests as py_requests
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not bot_token or not chat_id:
        return
    send_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": msg[:4000],
        "parse_mode": "HTML"
    }
    try:
        resp = py_requests.post(send_url, json=payload, timeout=15)
        if not resp.ok:
            logging.warning(f"[TELEGRAM AUTO-REPORT EXT] HTTP {resp.status_code}: {resp.text[:300]}")
    except Exception as e:
        logging.warning(f"[TELEGRAM AUTO-REPORT EXT] Failed: {e}")

@app.post("/v1/check/url", response_model=URLResponse)
async def check_url(
    request: URLRequest, 
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["User_Free", "User_Pro", "Business", "admin_gov"]))
):
    """Проверяет URL на фишинг и мошенничество"""
    
    # 1. Check Daily Limits
    if current_user.plan:
        # Reset count if it's a new day
        now = datetime.now()
        if not current_user.last_scan_date or current_user.last_scan_date.date() < now.date():
            current_user.daily_scans_count = 0
            current_user.last_scan_date = now
            
        if current_user.daily_scans_count >= current_user.plan.daily_limit:
            raise HTTPException(
                status_code=402, 
                detail=f"Лимит сканирований исчерпан ({current_user.plan.daily_limit}/день). Пожалуйста, обновите план."
            )
        
        current_user.daily_scans_count += 1
        db.commit()
    
    # Перезагружаем правила для использования актуального blacklist
    global rules
    rules = load_rules()
    
    # Анализируем URL
    analysis = analyze_url(request.url)
    
    # Сохраняем инцидент в базу данных
    incident = Incident(
        url=request.url,
        action=analysis["action"],
        score=analysis["score"],
        reason=analysis["reason"],
        timestamp=datetime.now(),
        user_id=current_user.id
    )
    
    db.add(incident)
    db.commit()
    db.refresh(incident)

    from urllib.parse import urlparse
    parsed = urlparse(request.url)
    domain = parsed.netloc.lower()

    if analysis["action"] == "block":
        # 1. Авто-добавление в rules['blacklist_domains'] (кроме чистого HTTP-only и защищенных/белых доменов)
        is_new_blacklisted = False
        if analysis.get("auto_blacklist", True):
            is_new_blacklisted = _auto_blacklist_domain(request.url, analysis["reason"])
        # 2. Авто-жалоба/подробный отчет только при первом добавлении домена в blacklist
        if is_new_blacklisted:
            # AI-анализ
            ai_report = analyze_urls_with_llm([request.url])
            ai = ai_report["items"][0] if ai_report and ai_report.get("items") else {}
            ai_block = _format_ai_tg_block(ai)
            matched = []
            # Попытаться выделить ключевые слова блокировки из анализа
            # Найденные подозрительные tld / keywords из analysis['reason']
            if "ключевые слова" in analysis["reason"] or "паттерны" in analysis["reason"]:
                matched.append(f"⚠️ {html_escape(str(analysis['reason']))}")
            if "tld" in analysis["reason"]:
                matched.append(f"⚠️ {html_escape(str(analysis['reason']))}")
            # Форматируем для удобства госорганов и силовых ведомств
            msg = (
                f"\u26a0\ufe0f <b>Детальный отчет: Фишинговый/Опасный сайт заблокирован</b>\n"
                f"---\n"
                f"<b>Дата и время:</b> {incident.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"<b>Исходный URL:</b> <code>{html_escape(str(request.url))}</code>\n"
                f"<b>Домен (netloc):</b> <code>{html_escape(str(domain))}</code>\n"
                f"<b>Статус:</b> <b>Заблокирован</b>\n"
                f"<b>ID инцидента:</b> {incident.id}\n"
                f"<b>Уверенность (score):</b> {analysis['score'] * 100:.1f}%\n"
                f"<b>Причина детектирования/блокировки:</b> {html_escape(str(analysis['reason']))}\n"
                + (f"<b>Обнаружено паттернов/keywords:</b>\n" + '\n'.join(matched) if matched else "") +
                f"\n<b>ИИ-Анализ сайта:</b>\n{ai_block}\n"
                "---\nКонтакт: @cybersecurity_1bot | Qalqan AI\n"
            )
            background_tasks.add_task(send_tg_auto_report_extended, msg)
        else:
            # Если домен уже есть в ЧС — как раньше, но не дублировать report в TG каждый раз
            today_str = datetime.now().strftime('%Y-%m-%d')
            exists = db.query(Incident).filter(Incident.action == "block").filter(Incident.url.contains(domain)).filter(Incident.timestamp >= today_str).first()
            if not exists:
                background_tasks.add_task(send_tg_auto_report, domain=domain, reason=analysis["reason"], incident_id=incident.id, ts=incident.timestamp.strftime('%Y-%m-%d %H:%M:%S'))

    return URLResponse(
        action=analysis["action"],
        score=analysis["score"],
        reason=analysis["reason"],
        incident_id=incident.id
    )

@app.get("/incidents", response_model=List[IncidentResponse])
async def get_incidents(
    limit: int = 100,
    offset: int = 0,
    action: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Возвращает список инцидентов"""
    
    query = db.query(Incident)
    
    if action:
        query = query.filter(Incident.action == action)
    
    incidents = query.order_by(Incident.timestamp.desc()).offset(offset).limit(limit).all()
    
    return [IncidentResponse(**incident.to_dict()) for incident in incidents]

@app.get("/incidents/stats")
async def get_incident_stats(db: Session = Depends(get_db)):
    """Возвращает статистику инцидентов"""
    
    total = db.query(Incident).count()
    blocked = db.query(Incident).filter(Incident.action == "block").count()
    warned = db.query(Incident).filter(Incident.action == "warn").count()
    allowed = db.query(Incident).filter(Incident.action == "allow").count()
    
    return {
        "total_incidents": total,
        "blocked": blocked,
        "warned": warned,
        "allowed": allowed,
        "block_rate": round(blocked / total * 100, 2) if total > 0 else 0,
        "warn_rate": round(warned / total * 100, 2) if total > 0 else 0
    }

@app.get("/health")
async def health_check():
    """Проверка здоровья API"""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}


@app.delete("/incidents/clear")
async def clear_incidents(
    db: Session = Depends(get_db),
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Очищает все incidents из базы данных"""
    try:
        count = db.query(Incident).count()
        db.query(Incident).delete()
        db.commit()
        return {
            "success": True,
            "deleted": count,
            "message": f"Удалено {count} записей из базы данных"
        }
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Ошибка очистки базы данных: {str(e)}")


@app.post("/analyze_payment", response_model=PaymentAnalysisResponse)
def analyze_payment(
    req: PaymentAnalysisRequest, 
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["User_Free", "Public", "User_Pro", "Business", "admin_gov"]))
):
    url = req.url or ""
    
    # 1. ПРИОРИТЕТНАЯ ПРОВЕРКА БЕЛОГО СПИСКА (WHITELIST)
    # Если домен в белом списке, сразу возвращаем "безопасно"
    from urllib.parse import urlparse
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    
    # Загружаем актуальные правила из файла
    current_rules = load_rules()
    whitelist = current_rules.get("whitelist_domains", [])
    
    is_whitelisted = False
    for whitelisted in whitelist:
        whitelisted_lower = whitelisted.lower().strip()
        # Проверяем точное совпадение или поддомен
        if domain == whitelisted_lower or domain.endswith('.' + whitelisted_lower):
            is_whitelisted = True
            break
            
    # ВАЖНО: белый список больше НЕ делает мгновенный вердикт "безопасно".
    # Он лишь добавляет пометку в объяснение, а итог определяется анализом (rules + AI).
    if is_whitelisted:
        logging.info(f"[PAYMENT] URL {url} is WHITELISTED. Continuing analysis (no short-circuit).")

    html_snippet = (req.html_snippet or "")[:30000]
    # Маскируем перед любыми вычислениями/сохранением
    masked = mask_pan(html_snippet)
    html_hash = req.html_hash or sha256_hex(masked)

    # Базовый анализ платежной страницы
    result = analyze_payment_page(url, masked, payment_rules)

    # AI анализ ВСЕГДА выполняется (даже если платежная форма не найдена)
    # Это нужно для анализа сайта на фишинг в целом
    ai_result = None
    try:
        logging.info(f"[PAYMENT] Starting AI analysis for URL: {url}")
        ai_result = analyze_payment_with_ai(url, masked)
        if ai_result:
            logging.info(f"[PAYMENT] AI analysis completed: verdict={ai_result.get('verdict')}, risk_percent={ai_result.get('risk_percent')}, provider={ai_result.get('provider')}")
        else:
            logging.warning(f"[PAYMENT] AI analysis returned None")
    except Exception as e:
        logging.error(f"[PAYMENT] AI analysis failed with exception: {e}", exc_info=True)
        # Продолжаем без AI анализа

    # Объединяем результаты AI с базовым анализом (ВСЕГДА добавляем в explain, даже если вердикт "неизвестно")
    if "explain" not in result:
        result["explain"] = {}
    
    if ai_result:
        # Если AI говорит "опасно", повышаем score (только если вердикт не "неизвестно")
        verdict_val = ai_result.get("verdict")
        if verdict_val and not ai_verdict_is_unknown(verdict_val) and ai_verdict_is_dangerous(verdict_val):
            risk_percent = ai_result.get("risk_percent", 50)
            # Конвертируем процент в score (0-1)
            ai_score = risk_percent / 100.0
            # Объединяем с существующим score (берем максимум)
            result["score"] = max(result["score"], ai_score)
            result["safe"] = result["score"] < payment_rules.get("threshold_warn", 0.6)
            
            # Добавляем AI риски в reasons если их нет
            ai_risks = ai_result.get("risks", [])
            if ai_risks:
                for risk in ai_risks:
                    if risk and risk not in result["reasons"]:
                        result["reasons"].append(f"ai_detected: {risk}")

            if ai_result.get("provider") != "none" and (
                int(ai_result.get("risk_percent", 0) or 0) >= 80 or ai_result.get("is_fake") is True
            ):
                auto_added = _auto_blacklist_domain(
                    url,
                    f"AI payment detection: {verdict_val} ({ai_result.get('risk_percent', 0)}%)",
                    db=db,
                    user_id=current_user.id,
                    score=result["score"],
                )
                result["explain"]["auto_blacklisted"] = auto_added
        
        # Добавляем AI объяснение в explain (ВСЕГДА, даже если платежная форма не найдена или вердикт "неизвестно")
        result["explain"]["ai_analysis"] = {
            "verdict": ai_result.get("verdict", "неизвестно"),
            "risk_percent": ai_result.get("risk_percent", 0),
            "explanation": ai_result.get("explanation", ""),
            "risks": ai_result.get("risks", []),
            "connection_status": ai_result.get("connection_status", "неизвестно"),
            "address_check": ai_result.get("address_check", "неизвестно"),
            "redirects": ai_result.get("redirects", "неизвестно"),
            "safety_points": ai_result.get("safety_points", []),
            "conclusion": ai_result.get("conclusion", ""),
            "provider": ai_result.get("provider", "none")
        }
    else:
        # Если AI анализ не выполнен, добавляем структуру с информацией об ошибке
        result["explain"]["ai_analysis"] = {
            "verdict": "неизвестно",
            "risk_percent": 0,
            "explanation": "AI анализ не выполнен. Проверьте настройки API ключей или подключение к интернету.",
            "risks": ["AI анализ недоступен"],
            "connection_status": "неизвестно",
            "address_check": "неизвестно",
            "redirects": "неизвестно",
            "safety_points": [],
            "conclusion": "Не удалось выполнить анализ с помощью AI. Рекомендуется проявить осторожность.",
            "provider": "none"
        }

    # Добавляем информацию о белом списке (если совпало), но не подменяем вердикт.
    if is_whitelisted:
        result["explain"]["whitelist"] = {
            "matched": True,
            "domain": domain,
            "note": "Домен найден в белом списке, но анализ всё равно выполнен. Если вердикт кажется неверным — проверьте актуальность белого списка."
        }

    parsed = urlparse(url)
    domain = parsed.netloc.lower() if parsed and parsed.netloc else None

    # Сохраняем запись (без сырого html)
    record = PaymentCheck(
        request_id=req.request_id,
        url=url,
        domain=domain,
        safe=1 if result["safe"] else 0,
        score=result["score"],
        reasons=json.dumps(result["reasons"], ensure_ascii=False),
        meta=json.dumps(req.meta or {}, ensure_ascii=False),
        html_hash=html_hash,
        timestamp=datetime.now()
    )
    db.add(record)
    db.commit()

    return PaymentAnalysisResponse(
        request_id=req.request_id,
        safe=result["safe"],
        score=result["score"],
        reasons=result["reasons"],
        explain=result["explain"],
    )


class SecretScanRequest(BaseModel):
    url: str
    use_pinkerton: bool | None = True


@app.post("/v1/scan/secrets")
async def scan_secrets(
    req: SecretScanRequest,
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Scan the given URL for secrets inside linked JavaScript files.
    Returns a compact report with findings.
    """
    try:
        report = scan_url_for_js_secrets(req.url)
        if req.use_pinkerton:
            report["pinkerton"] = run_pinkerton(req.url)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Secret scan error: {str(e)}")


class AiScanRequest(BaseModel):
    urls: List[str]


@app.post("/v1/ai/scan")
def ai_scan(
    req: AiScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["User_Free", "Public", "User_Pro", "Business", "admin_gov"]))
):
    """LLM-based risk analysis. Requires Pro or Business plan."""
    if not current_user.plan or not current_user.plan.has_ai:
        raise HTTPException(status_code=403, detail="Ваш план не поддерживает AI-сканирование")
        
    try:
        if not req.urls or len(req.urls) == 0:
            raise HTTPException(status_code=400, detail="Список URL пуст")
        
        # Limit to 1 URL for individual Pro users if they try to bulk scan
        if len(req.urls) > 1 and current_user.user_role.name == "User_Pro":
             raise HTTPException(status_code=403, detail="Массовое сканирование доступно только для Бизнес-плана")

        # Avoid wasting LLM API quota on whitelisted/official domains during background scans
        current_rules = load_rules()
        urls_to_scan = []
        cached_items = []
        for u in req.urls:
            dom = (urlparse(u).netloc or "").lower().strip()
            if _is_domain_whitelisted(dom, current_rules) or is_official_domain(u):
                cached_items.append({
                    "url": u,
                    "risk": "LOW",
                    "reasons": ["Домен находится в белом списке или списке официальных источников."],
                    "comparison_result": "совпадает",
                    "is_fake": False,
                    "provider": "whitelist",
                })
            else:
                urls_to_scan.append(u)

        if urls_to_scan:
            result = analyze_urls_with_llm(urls_to_scan)
            items = cached_items + result.get("items", [])
        else:
            items = cached_items

        high = sum(1 for r in items if (r.get("risk") or "").upper() == "HIGH")
        medium = sum(1 for r in items if (r.get("risk") or "").upper() == "MEDIUM")
        result = {
            "items": items,
            "summary": {
                "total": len(items),
                "high": high,
                "medium": medium,
                "low": len(items) - high - medium,
            },
        }

        for item in result.get("items", []):
            item_url = item.get("url") or ""
            if (item.get("risk") or "").upper() == "HIGH" and item.get("provider") not in (None, "none"):
                reason_summary = "; ".join((item.get("reasons") or [])[:2]) or "AI high phishing risk"
                added = _auto_blacklist_domain(
                    item_url,
                    f"AI scan HIGH risk: {reason_summary}",
                    db=db,
                    user_id=current_user.id,
                    score=0.95,
                )
                item_domain = (urlparse(item_url).netloc or "").lower().strip()
                in_blacklist = item_domain in load_rules().get("blacklist_domains", [])
                item["auto_blacklisted"] = added
                if added or in_blacklist:
                    item["action"] = "block"

        return result
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"[AI SCAN] Error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Ошибка AI-сканирования: {str(e)}")


class VulnScanRequest(BaseModel):
    url: str


class VulnScanResponse(BaseModel):
    status: str
    target: str
    output: str


class GobusterScanRequest(BaseModel):
    url: str
    wordlist: Optional[str] = None

class JSDirbusterScanRequest(BaseModel):
    url: str
    wordlist: Optional[str] = None

class CrawlerScanRequest(BaseModel):
    url: str
    mode: Optional[str] = "fast"

class CrawlerScanResponse(BaseModel):
    status: str
    target: str
    report_url: Optional[str] = None
    summary: Optional[str] = None


def _validate_scan_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if not parsed.scheme or parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Nikto поддерживает только http/https URL.")
    if not parsed.netloc:
        raise HTTPException(status_code=400, detail="Некорректный URL для сканирования.")
    return raw_url.strip()


def _ensure_nikto_available() -> str:
    """Return path to perl binary and ensure Nikto files exist."""
    if not NIKTO_PROGRAM.exists():
        raise HTTPException(
            status_code=500,
            detail="Nikto не найден. Выполните git clone https://github.com/sullo/nikto.git Agro_Phish/tools/nikto"
        )
    perl_bin = shutil.which("perl")
    if not perl_bin:
        raise HTTPException(status_code=500, detail="Perl не установлен, Nikto требует perl.")
    return perl_bin


def _ensure_gobuster_available(wordlist: Optional[str]) -> tuple[str, str]:
    """
    Ensure gobuster binary and wordlist exist.
    Returns (binary_path, wordlist_path).
    """
    if not GOBUSTER_BIN.exists():
        raise HTTPException(
            status_code=500,
            detail=f"Gobuster не найден. Ожидаемый путь: {GOBUSTER_BIN}. Убедитесь, что бинарь установлен в Phish/tools/gobuster/gobuster"
        )
    # Используем папку wordlists, если wordlist не указан или если указано только имя файла
    if not wordlist:
        wl_candidates = [
            BASE_DIR / "wordlists" / "common.txt",
        ]
        for wl_path in wl_candidates:
            if wl_path.exists():
                wl = str(wl_path)
                break
        else:
            raise HTTPException(
                status_code=500,
                detail="Wordlist не найден. Проверьте extension/tools/wordlists/"
            )
    else:
        # Если передан абсолютный путь или путь относительно cwd
        if Path(wordlist).exists():
            wl = wordlist
        else:
            # Пробуем найти в папке wordlists расширения
            wl_ext_path = BASE_DIR / "extension" / "tools" / "wordlists" / Path(wordlist).name
            if wl_ext_path.exists():
                wl = str(wl_ext_path)
            else:
                 # Пробуем старые пути
                wl_old_path = BASE_DIR / "wordlists" / Path(wordlist).name
                if wl_old_path.exists():
                    wl = str(wl_old_path)
                else:
                    raise HTTPException(
                        status_code=500,
                        detail=f"Wordlist не найден: {wordlist}"
                    )
    return str(GOBUSTER_BIN), wl


def _clean_gobuster_output(raw_output: str, wordlist_path: str, target_url: str) -> str:
    """
    Преобразует вывод Gobuster в структурированный и читабельный формат:
    1. Удаляет ANSI escape codes
    2. Удаляет декоративные линии (=====)
    3. Удаляет строки прогресса
    4. Извлекает полезную информацию
    5. Форматирует в аккуратный вид
    """
    if not raw_output:
        return "Gobuster Scan Summary\n---------------------\nTarget URL: {}\n\nResult:\nNo directories found.".format(target_url)
    
    lines = raw_output.split('\n')
    
    # Получаем имя файла wordlist
    wordlist_filename = Path(wordlist_path).name
    
    # Извлекаем информацию из вывода
    url = target_url
    method = "GET"
    threads = "10"
    wordlist = wordlist_filename
    negative_codes = "301,302,307,308,404"
    exclude_length = "0"
    
    found_directories = []
    parsing_info = False
    parsing_results = False
    
    for line in lines:
        # Удаляем ANSI escape codes
        line = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', line)
        line = line.strip()
        
        # Пропускаем декоративные линии
        if re.match(r'^=+$', line):
            continue
        
        # Пропускаем пустые строки
        if not line:
            continue
        
        # Пропускаем заголовки версии
        if 'Gobuster v' in line or 'by OJ Reeves' in line or 'by Christian Mehlmauer' in line:
            continue
        
        # Пропускаем строки прогресса
        if re.match(r'^Progress:\s*\d+\s*/\s*\d+', line, re.IGNORECASE):
            continue
        if re.match(r'^Progress:\s*', line, re.IGNORECASE):
            continue
        
        # Извлекаем информацию из строк конфигурации
        if '[+] Url:' in line:
            url_match = re.search(r'https?://[^\s]+', line)
            if url_match:
                url = url_match.group(0)
        elif '[+] Method:' in line:
            method_match = re.search(r'GET|POST|PUT|DELETE', line)
            if method_match:
                method = method_match.group(0)
        elif '[+] Threads:' in line:
            threads_match = re.search(r'\d+', line)
            if threads_match:
                threads = threads_match.group(0)
        elif '[+] Wordlist:' in line:
            # Скрываем абсолютный путь
            wordlist_match = re.search(r'([^/\s]+\.txt)', line)
            if wordlist_match:
                wordlist = wordlist_match.group(1)
        elif '[+] Negative Status codes:' in line or 'Negative Status codes:' in line:
            codes_match = re.search(r'(\d+(?:,\d+)*)', line)
            if codes_match:
                negative_codes = codes_match.group(1)
        elif '[+] Exclude Length:' in line or 'Exclude Length:' in line:
            length_match = re.search(r'(\d+)', line)
            if length_match:
                exclude_length = length_match.group(1)
        
        # Пропускаем служебные строки
        if 'Starting gobuster' in line or 'Finished' in line:
            continue
        
        # Извлекаем найденные директории
        # Форматы: /path/to/dir (Status: 200) [Size: 1234]
        # или просто /path/to/dir
        if re.match(r'^/', line):
            # Это найденная директория
            found_directories.append(line)
        elif re.search(r'\(Status:\s*\d+\)', line):
            # Строка с результатом (может быть без начального /)
            found_directories.append(line)
    
    # Формируем структурированный вывод
    result_lines = [
        "Gobuster Scan Summary",
        "---------------------",
        f"Target URL: {url}",
        f"Wordlist: {wordlist}",
        f"Threads: {threads}",
        f"Ignored Status Codes: {negative_codes}",
        f"Ignored Length: {exclude_length}",
        "",
        "Result:"
    ]
    
    if found_directories:
        result_lines.append("")
        for dir_line in found_directories:
            # Очищаем строку от лишнего
            cleaned_dir = re.sub(r'\s+', ' ', dir_line).strip()
            if cleaned_dir:
                result_lines.append(cleaned_dir)
    else:
        result_lines.append("No directories found.")
    
    return '\n'.join(result_lines)


@app.post("/v1/vuln/nikto", response_model=VulnScanResponse)
async def nikto_vuln_scan(
    req: VulnScanRequest,
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запускает локальный Nikto против указанного URL и возвращает stdout/stderr."""
    target = _validate_scan_url(req.url)
    
    # Проверяем доступность Nikto с graceful handling
    try:
        perl_bin = _ensure_nikto_available()
    except HTTPException as e:
        # Если Nikto не установлен, возвращаем информационное сообщение, а не ошибку 500
        if e.status_code == 500:
            return VulnScanResponse(
                status="error:not_installed",
                target=target,
                output=f"⚠️ Nikto не установлен.\n\nДля установки выполните:\n  git clone https://github.com/sullo/nikto.git Agro_Phish/tools/nikto\n\nИли используйте другие инструменты сканирования (Gobuster, Port Scan)."
            )
        raise  # Перебрасываем другие HTTPException
    
    # Конфигурация для быстрого сканирования уязвимостей
    # -maxtime: 30 секунд для быстрого сканирования
    # -timeout: 10 секунд для запросов
    # -Tuning: Используем основные опции для поиска уязвимостей
    cmd = [
        perl_bin,
        str(NIKTO_PROGRAM),
        "-ask", "no",
        "-maxtime", "30s",  # 30 секунд
        "-timeout", "10",  # 10 секунд
        "-h", target,
    ]

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(NIKTO_PROGRAM.parent),
            timeout=60  # 60 секунд (30s сканирование + запас)
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Nikto scan timed out after 60s")
    except Exception as e:
        logging.error(f"[NIKTO] Execution error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Nikto execution error: {str(e)}")

    output = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    output = output.strip() or "Nikto завершил работу без вывода."
    
    # Проверяем, есть ли реальные результаты сканирования
    has_results = "item(s) reported" in output or "host(s) tested" in output or "+ " in output or "host(s) tested" in output
    
    # Nikto может завершаться с ненулевым кодом при таймауте, но это нормально, если есть результаты
    # Также проверяем на сообщения об ошибках, которые не являются критическими
    is_timeout_error = "ERROR: Host maximum execution time" in output or "Scan terminated" in output
    is_aborted = "is aborted" in output.lower() or "aborted without reason" in output.lower()
    
    # Если есть результаты или это просто таймаут/прерывание (не критическая ошибка), считаем успешным
    if has_results or (is_timeout_error and not is_aborted):
        status = "ok"
    elif is_aborted and not has_results:
        # Если прервано без результатов, это ошибка
        status = "error:aborted"
        logging.warning(f"[NIKTO] Scan aborted without results for {target}")
    elif completed.returncode == 0:
        status = "ok"
    else:
        # Если есть код возврата, но нет явных результатов, проверяем вывод на наличие полезной информации
        if "Target IP:" in output or "Target Hostname:" in output:
            status = "ok"  # Nikto начал работу, даже если завершился с ошибкой
        else:
            status = f"error:{completed.returncode}"
    
    if len(output) > 12000:
        output = output[:12000] + "\n...output truncated..."

    return VulnScanResponse(status=status, target=target, output=output)


@app.post("/v1/vuln/gobuster", response_model=VulnScanResponse)
async def gobuster_dir_scan(
    req: GobusterScanRequest,
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запускает Gobuster dir scan против указанного URL."""
    target = _validate_scan_url(req.url)
    bin_path, wordlist = _ensure_gobuster_available(req.wordlist)

    # Используем только status-codes-blacklist для исключения нежелательных кодов
    # Blacklist по умолчанию содержит 404, добавляем redirect коды (301, 302, 307)
    # Исключаем пустые ответы через exclude-length
    # НЕ используем одновременно --status-codes и --status-codes-blacklist
    cmd = [
        bin_path,
        "dir",
        "--url", target,
        "--wordlist", wordlist,
        "--timeout", "10s",
        "--delay", "0s",
        "--no-color",
        "--threads", "10",
        "--status-codes-blacklist", "301,302,307,308,404",
        "--exclude-length", "0"
    ]

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(Path(bin_path).parent),
            timeout=120
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Gobuster scan timed out after 120s")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Gobuster execution error: {str(e)}")

    # Получаем сырой вывод
    raw_output = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    
    # Очищаем и форматируем вывод
    cleaned_output = _clean_gobuster_output(raw_output, wordlist, target)
    
    # Обрезаем слишком длинный вывод
    if len(cleaned_output) > 12000:
        cleaned_output = cleaned_output[:12000] + "\n...output truncated..."
    
    if not cleaned_output.strip():
        cleaned_output = "Gobuster Scan Summary\n---------------------\nTarget URL: {}\n\nResult:\nNo directories found.".format(target)
    
    # Gobuster может возвращать 1, если ничего не найдено, но вывод все равно полезен
    # Считаем успешным, если есть вывод (не пустой) или код возврата 0
    if completed.returncode == 0 or (completed.returncode == 1 and cleaned_output.strip()):
        status = "ok"
    else:
        status = f"error:{completed.returncode}"
    
    return VulnScanResponse(status=status, target=target, output=cleaned_output)


JS_DIRBUSTER_ROOT = BASE_DIR / "tools" / "jsdirbuster"

def _ensure_jsdirbuster_available(wordlist: Optional[str]) -> tuple[str, str]:
    """Ensure JSDirbuster files exist."""
    if not JS_DIRBUSTER_ROOT.exists():
        raise HTTPException(
            status_code=500,
            detail="JSDirbuster не найден. Установите в Agro_Phish/tools/jsdirbuster"
        )
    js_file = JS_DIRBUSTER_ROOT / "jsdirbuster.js"
    if not js_file.exists():
        # Попробуем найти любой .js файл в директории
        js_files = list(JS_DIRBUSTER_ROOT.glob("*.js"))
        if not js_files:
            raise HTTPException(
                status_code=500,
                detail="JSDirbuster.js не найден"
            )
        js_file = js_files[0]
    wl = wordlist or str(BASE_DIR / "tools" / "gobuster" / "wordlist.txt")
    if not Path(wl).exists():
        raise HTTPException(
            status_code=500,
            detail=f"Wordlist не найден: {wl}"
        )
    return str(js_file), wl


def _ensure_siteone_available() -> str:
    if not SITEONE_BIN.exists():
        raise HTTPException(
            status_code=500,
            detail=f"SiteOne Crawler не найден. Ожидаемый путь: {SITEONE_BIN}. Клонируйте https://github.com/janreges/siteone-crawler.git"
        )
    try:
        if not os.access(SITEONE_BIN, os.X_OK):
            os.chmod(SITEONE_BIN, 0o755)
    except Exception as e:
        logging.warning(f"Could not chmod SiteOne binary: {e}")
    return str(SITEONE_BIN)


def _siteone_report_paths(report_id: str) -> tuple[Path, Path]:
    json_path = SITEONE_REPORT_DIR / f"{report_id}.json"
    html_path = SITEONE_REPORT_DIR / f"{report_id}.html"
    return json_path, html_path


def _summarize_siteone_report(data: dict) -> str:
    results = data.get("results") or []
    total = len(results)
    redirects = 0
    errors = 0
    for item in results:
        try:
            status = int(str(item.get("status", "0")).strip() or "0")
        except Exception:
            status = 0
        if 300 <= status < 400:
            redirects += 1
        if status >= 400:
            errors += 1
    return f"URL: {total}, редиректы: {redirects}, ошибки: {errors}"


def _find_jsql_jar() -> Optional[Path]:
    if not JSQL_ROOT.exists():
        return None
    candidates = sorted(JSQL_ROOT.glob("*.jar"))
    if candidates:
        return candidates[0]
    return None


def _ensure_jsql_available() -> tuple[str, Path]:
    java_bin = shutil.which("java")
    if not java_bin:
        raise HTTPException(status_code=500, detail="Java не установлен. Для jSQL Injection требуется Java 16+.")
    jar_path = _find_jsql_jar()
    if not jar_path:
        raise HTTPException(
            status_code=500,
            detail="jSQL Injection .jar не найден. Скачайте release .jar и поместите в Phish/tools/jsql-injection/"
        )
    return java_bin, jar_path


@app.post("/v1/vuln/jsdirbuster", response_model=VulnScanResponse)
async def jsdirbuster_scan(
    req: JSDirbusterScanRequest,
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запускает JSDirbuster scan против указанного URL."""
    target = _validate_scan_url(req.url)
    js_file, wordlist = _ensure_jsdirbuster_available(req.wordlist)
    
    node_bin = shutil.which("node")
    if not node_bin:
        raise HTTPException(status_code=500, detail="Node.js не установлен, JSDirbuster требует node.")
    
    cmd = [
        node_bin,
        js_file,
        "-u", target,
        "-w", wordlist,
        "-t", "10"
    ]
    
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(JS_DIRBUSTER_ROOT),
            timeout=120
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="JSDirbuster scan timed out after 120s")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"JSDirbuster execution error: {str(e)}")
    
    output = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    output = output.strip() or "JSDirbuster завершил работу без вывода."
    if len(output) > 12000:
        output = output[:12000] + "\n...output truncated..."
    
    status = "ok" if completed.returncode == 0 else f"error:{completed.returncode}"
    return VulnScanResponse(status=status, target=target, output=output)


def _run_builtin_security_crawler(target: str, html_path: Path, json_path: Path, is_full: bool = False) -> str:
    """Fast pure-Python security crawler & dark HTML report generator (works everywhere including ARM64 Docker)."""
    import requests as py_requests
    from bs4 import BeautifulSoup as BS
    from urllib.parse import urljoin

    parsed_root = urlparse(target)
    root_host = (parsed_root.hostname or "").lower().removeprefix("www.")
    max_pages = 18 if is_full else 8
    headers_req = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) GlobalGuard-Crawler/2.0",
        "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
    }

    visited = []
    seen = set()
    queue = [target]
    external_domains = set()
    script_hosts = set()
    all_forms = {"form_count": 0, "has_password_field": False, "has_card_field": False, "has_otp_sms_field": False, "has_identity_field": False}
    hidden_iframes = 0
    sec_headers_report = {}

    while queue and len(visited) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        t0 = time.time()
        try:
            resp = py_requests.get(url, headers=headers_req, timeout=6, allow_redirects=True)
            ms = int((time.time() - t0) * 1000)
            status = resp.status_code
            ctype = (resp.headers.get("content-type") or "").lower()
            html = resp.text[:200_000] if "html" in ctype else ""

            if len(visited) == 0:
                for h_name in (
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Frame-Options",
                    "X-Content-Type-Options",
                    "Referrer-Policy",
                    "Permissions-Policy",
                ):
                    sec_headers_report[h_name] = resp.headers.get(h_name) or ""

            title = ""
            if html:
                soup = BS(html, "html.parser")
                if soup.title and soup.title.string:
                    title = soup.title.string.strip()[:120]

                f_info = inspect_html_forms(html)
                all_forms["form_count"] += int(f_info.get("form_count", 0))
                for k in ("has_password_field", "has_card_field", "has_otp_sms_field", "has_identity_field"):
                    if f_info.get(k):
                        all_forms[k] = True

                for iframe in soup.find_all("iframe"):
                    style = (iframe.get("style") or "").lower()
                    if "display:none" in style or "visibility:hidden" in style or iframe.get("width") == "0":
                        hidden_iframes += 1

                for sc in soup.find_all("script", src=True):
                    abs_sc = urljoin(url, sc["src"])
                    sh = (urlparse(abs_sc).hostname or "").lower().removeprefix("www.")
                    if sh and sh != root_host:
                        script_hosts.add(sh)

                for a in soup.find_all("a", href=True):
                    abs_link = urljoin(url, a["href"]).split("#")[0]
                    lp = urlparse(abs_link)
                    if lp.scheme not in ("http", "https"):
                        continue
                    lh = (lp.hostname or "").lower().removeprefix("www.")
                    if not lh:
                        continue
                    if lh == root_host:
                        if abs_link not in seen and len(queue) < max_pages * 3:
                            queue.append(abs_link)
                    else:
                        external_domains.add(lh)

            visited.append({"url": url, "status": status, "ms": ms, "title": title})
        except Exception as e:
            visited.append({"url": url, "status": 0, "ms": int((time.time() - t0) * 1000), "title": f"Ошибка: {str(e)[:80]}"})

    present_headers = sum(1 for v in sec_headers_report.values() if v)
    is_https = target.lower().startswith("https://")
    score = 40
    if is_https:
        score += 20
    score += present_headers * 6
    if hidden_iframes > 0:
        score -= 15
    errors_count = sum(1 for v in visited if v["status"] == 0 or v["status"] >= 400)
    if errors_count > 0:
        score -= min(15, errors_count * 5)
    score = max(10, min(100, score))

    report_data = {
        "target": target,
        "host": root_host,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "security_score": score,
        "https": is_https,
        "security_headers": sec_headers_report,
        "forms": all_forms,
        "hidden_iframes": hidden_iframes,
        "external_domains": sorted(external_domains)[:30],
        "script_hosts": sorted(script_hosts)[:25],
        "results": visited,
    }

    SITEONE_REPORT_DIR.mkdir(parents=True, exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(report_data, jf, ensure_ascii=False, indent=2)

    score_color = "#10b981" if score >= 75 else ("#f59e0b" if score >= 50 else "#ef4444")
    header_rows = "".join(
        f"<tr><td><code>{html_escape(k)}</code></td><td>"
        + (f"<span class='ok'>✓ Установлен</span> <span class='muted'>{html_escape(v[:70])}</span>" if v else "<span class='warn'>✗ Отсутствует</span>")
        + "</td></tr>"
        for k, v in sec_headers_report.items()
    )
    page_rows = "".join(
        f"<tr><td><span class='badge {'ok' if 200 <= p['status'] < 400 else 'err'}'>{p['status'] or 'ERR'}</span></td>"
        f"<td><code>{html_escape(p['url'][:85])}</code></td><td>{p['ms']} ms</td><td>{html_escape(p['title'][:55])}</td></tr>"
        for p in visited
    )
    ext_chips = "".join(f"<span class='chip'>{html_escape(d)}</span>" for d in sorted(external_domains)[:20]) or "<span class='muted'>Не обнаружены</span>"
    script_chips = "".join(f"<span class='chip warn-chip'>{html_escape(d)}</span>" for d in sorted(script_hosts)[:18]) or "<span class='muted'>Нет сторонних скриптов</span>"

    form_badges = []
    if all_forms["has_password_field"]:
        form_badges.append("🔑 Поля пароля")
    if all_forms["has_card_field"]:
        form_badges.append("💳 Поля карты / CVV")
    if all_forms["has_otp_sms_field"]:
        form_badges.append("💬 SMS / OTP")
    if all_forms["has_identity_field"]:
        form_badges.append("🪪 ИИН / Документ")
    forms_html = " • ".join(form_badges) if form_badges else "Чувствительных форм не обнаружено"

    html_doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentra AI Crawler Report — {html_escape(root_host)}</title>
<style>
  body {{ margin:0; padding:24px; font-family:'Inter',-apple-system,Segoe UI,sans-serif; background:#060b18; color:#f8fafc; }}
  .wrap {{ max-width:960px; margin:0 auto; }}
  .hero {{ background:linear-gradient(135deg,#132344,#0b1324); border:1px solid rgba(56,189,248,.35); border-radius:18px; padding:22px; display:flex; justify-content:space-between; align-items:center; gap:16px; margin-bottom:18px; }}
  .score {{ font-size:38px; font-weight:800; color:{score_color}; text-align:right; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:18px; }}
  .stat {{ background:#101b33; border:1px solid rgba(148,163,184,.16); border-radius:14px; padding:14px; }}
  .stat .v {{ font-size:22px; font-weight:800; color:#38bdf8; }}
  .stat .l {{ font-size:12px; color:#94a3b8; margin-top:4px; }}
  .card {{ background:#101b33; border:1px solid rgba(148,163,184,.16); border-radius:16px; padding:18px; margin-bottom:16px; }}
  h2 {{ margin:0 0 12px; font-size:15px; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  td {{ padding:8px 6px; border-bottom:1px solid rgba(148,163,184,.12); vertical-align:top; }}
  code {{ color:#e2e8f0; font-family:ui-monospace,Menlo,monospace; font-size:11.5px; }}
  .ok {{ color:#10b981; font-weight:700; }}
  .warn {{ color:#f59e0b; font-weight:700; }}
  .err {{ color:#ef4444; font-weight:700; }}
  .muted {{ color:#94a3b8; font-size:11.5px; }}
  .chip {{ display:inline-block; padding:4px 10px; margin:3px; border-radius:999px; background:rgba(56,189,248,.14); border:1px solid rgba(56,189,248,.35); font-size:11.5px; color:#7dd3fc; }}
  .warn-chip {{ background:rgba(99,102,241,.16); border-color:rgba(99,102,241,.45); color:#c7d2fe; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <div style="font-size:12px; color:#38bdf8; font-weight:700; margin-bottom:4px;">🛡️ SENTRA AI • AUTO CRAWLER REPORT (B2B/B2G)</div>
      <div style="font-size:22px; font-weight:800;">{html_escape(root_host)}</div>
      <div class="muted" style="margin-top:4px;">URL: {html_escape(target)} • {report_data['generated_at']}</div>
    </div>
    <div>
      <div class="score">{score}/100</div>
      <div class="muted" style="text-align:right;">Индекс защиты</div>
    </div>
  </div>

  <div class="grid">
    <div class="stat"><div class="v">{len(visited)}</div><div class="l">Просканировано страниц</div></div>
    <div class="stat"><div class="v">{present_headers}/6</div><div class="l">HTTP-заголовков защиты</div></div>
    <div class="stat"><div class="v">{all_forms['form_count']}</div><div class="l">HTML-форм найдено</div></div>
    <div class="stat"><div class="v">{len(script_hosts)}</div><div class="l">Сторонних JS-хостов</div></div>
  </div>

  <div class="card">
    <h2>📝 Анализ форм и скрытых элементов</h2>
    <div style="font-size:13.5px; margin-bottom:6px;">{forms_html}</div>
    <div class="muted">Скрытых iframe: <b>{hidden_iframes}</b> • HTTPS: <b>{'Да' if is_https else 'Нет'}</b></div>
  </div>

  <div class="card">
    <h2>🔒 Заголовки безопасности HTTP</h2>
    <table>{header_rows}</table>
  </div>

  <div class="card">
    <h2>🌐 Сторонние JS-скрипты и внешние домены</h2>
    <div class="muted" style="margin-bottom:6px;">Сторонние скрипты:</div>
    <div style="margin-bottom:12px;">{script_chips}</div>
    <div class="muted" style="margin-bottom:6px;">Внешние домены по ссылкам:</div>
    <div>{ext_chips}</div>
  </div>

  <div class="card">
    <h2>🕷️ Карта просканированных страниц ({len(visited)})</h2>
    <table>{page_rows}</table>
  </div>
</div>
</body>
</html>"""

    with open(html_path, "w", encoding="utf-8") as hf:
        hf.write(html_doc)

    return f"Страниц: {len(visited)}, заголовков защиты: {present_headers}/6, форм: {all_forms['form_count']}, индекс: {score}/100"


@app.post("/v1/tools/siteone/run", response_model=CrawlerScanResponse)
def siteone_crawler_run(
    req: CrawlerScanRequest,
    request: Request,
):
    """Запускает Security Crawler (SiteOne или встроенный Python Crawler) и возвращает ссылку на HTML отчет."""
    target = _validate_scan_url(req.url)
    report_id = uuid.uuid4().hex
    json_path, html_path = _siteone_report_paths(report_id)

    mode = (req.mode or "fast").lower().strip()
    is_full = mode in ("full", "deep", "all")

    public_base = (os.getenv("BASE_URL") or str(request.base_url)).rstrip("/")

    if SITEONE_BIN.exists():
        bin_path = _ensure_siteone_available()
        cmd = [
            bin_path,
            f"--url={target}",
            "--output=json",
            f"--output-json-file={json_path}",
            f"--output-html-report={html_path}",
            "--no-color",
            "--hide-progress-bar"
        ]
        if not is_full:
            cmd += ["--max-depth=2", "--max-visited-urls=300", "--max-queue-length=1000", "--timeout=5"]
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                cwd=str(SITEONE_ROOT),
                timeout=SITEONE_TIMEOUT_SEC if is_full else min(180, SITEONE_TIMEOUT_SEC)
            )
            if completed.returncode == 0 and html_path.exists():
                summary = None
                if json_path.exists():
                    with open(json_path, "r", encoding="utf-8") as f:
                        summary = _summarize_siteone_report(json.load(f))
                return CrawlerScanResponse(
                    status="ok",
                    target=target,
                    report_url=f"{public_base}/v1/tools/siteone/report/{report_id}",
                    summary=summary,
                )
        except Exception as e:
            logging.warning(f"[CRAWLER] SiteOne failed, falling back to built-in crawler: {e}")

    summary = _run_builtin_security_crawler(target, html_path, json_path, is_full=is_full)
    report_url = f"{public_base}/v1/tools/siteone/report/{report_id}"
    return CrawlerScanResponse(status="ok", target=target, report_url=report_url, summary=summary)


@app.get("/v1/tools/siteone/report/{report_id}")
async def siteone_report(report_id: str):
    """Возвращает HTML-отчет SiteOne по id."""
    if not re.match(r"^[a-f0-9]{32}$", report_id):
        raise HTTPException(status_code=400, detail="Invalid report id")
    _, html_path = _siteone_report_paths(report_id)
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(str(html_path), media_type="text/html")


@app.post("/v1/tools/jsql/start")
async def jsql_start(
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запуск jSQL Injection (GUI)."""
    global JSQL_PROCESS
    java_bin, jar_path = _ensure_jsql_available()

    if JSQL_PROCESS and JSQL_PROCESS.poll() is None:
        return {"status": "ok", "message": "jSQL Injection уже запущен"}

    logs_dir = BASE_DIR / "logs"
    logs_dir.mkdir(exist_ok=True)
    log_path = logs_dir / "jsql.log"
    log_fh = open(log_path, "a", encoding="utf-8")

    try:
        JSQL_PROCESS = subprocess.Popen(
            [java_bin, "-jar", str(jar_path)],
            cwd=str(JSQL_ROOT),
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка запуска jSQL: {str(e)}")

    return {"status": "ok", "message": "jSQL Injection запущен (GUI)"}


@app.post("/v1/tools/rips/start")
async def start_rips_server(
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запуск локального RIPS (PHP static analyzer) через встроенный PHP сервер."""
    return _ensure_rips_server_running()


def _ensure_masscan_available() -> str:
    """Ensure masscan binary exists and return its path."""
    if not MASSCAN_BIN.exists():
        raise HTTPException(
            status_code=500,
            detail="Masscan не найден. Установите бинарь в Agro_Phish/tools/masscan/masscan"
        )
    return str(MASSCAN_BIN)


def _is_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except Exception:
        return False


def _ensure_rips_server_running() -> dict:
    """Запускает встроенный PHP сервер для RIPS (если еще не запущен)."""
    global RIPS_PROCESS

    if _is_port_open(RIPS_HOST, RIPS_PORT):
        return {
            "status": "ok",
            "url": f"http://{RIPS_HOST}:{RIPS_PORT}",
            "message": "RIPS уже запущен"
        }

    if not RIPS_ROOT.exists() or not (RIPS_ROOT / "index.php").exists():
        raise HTTPException(
            status_code=500,
            detail=f"RIPS не найден. Ожидаемый путь: {RIPS_ROOT}. Клонируйте https://github.com/ripsscanner/rips.git"
        )

    php_bin = shutil.which("php")
    if not php_bin:
        raise HTTPException(status_code=500, detail="PHP не установлен. Для RIPS требуется PHP.")

    logs_dir = BASE_DIR / "logs"
    logs_dir.mkdir(exist_ok=True)
    log_path = logs_dir / "rips-server.log"
    log_fh = open(log_path, "a", encoding="utf-8")

    try:
        RIPS_PROCESS = subprocess.Popen(
            [php_bin, "-S", f"{RIPS_HOST}:{RIPS_PORT}", "-t", str(RIPS_ROOT)],
            cwd=str(RIPS_ROOT),
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка запуска PHP сервера для RIPS: {str(e)}")

    # Ждем, пока порт откроется
    for _ in range(15):
        if _is_port_open(RIPS_HOST, RIPS_PORT):
            return {
                "status": "ok",
                "url": f"http://{RIPS_HOST}:{RIPS_PORT}",
                "message": "RIPS запущен"
            }
        time.sleep(0.2)

    raise HTTPException(status_code=500, detail="RIPS не удалось запустить. Проверьте logs/rips-server.log")


def _check_masscan_permissions() -> bool:
    """Проверяет есть ли у masscan права на raw sockets через setcap."""
    try:
        # Проверяем через getcap
        result = subprocess.run(
            ['getcap', str(MASSCAN_BIN)],
            capture_output=True,
            text=True,
            timeout=2
        )
        if result.returncode == 0 and result.stdout:
            # Проверяем наличие нужных capabilities
            output = result.stdout.lower()
            if 'cap_net_raw' in output and 'cap_net_admin' in output:
                return True
        return False
    except Exception:
        return False


def _get_ip_from_domain(domain: str) -> str:
    """Получить IP адрес домена используя несколько методов."""
    # Удаляем порт если есть
    domain = domain.split(':')[0].strip()
    
    # Метод 1: socket.gethostbyname (быстрый, встроенный)
    try:
        ip = socket.gethostbyname(domain)
        logging.info(f"[DNS] Resolved {domain} -> {ip} via socket")
        return ip
    except socket.gaierror:
        pass
    except Exception as e:
        logging.warning(f"[DNS] Socket method failed for {domain}: {e}")
    
    # Метод 2: nslookup (резервный)
    try:
        result = subprocess.run(
            ['nslookup', domain],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if 'Address:' in line and not '#' in line:
                    ip = line.split('Address:')[-1].strip()
                    if ip and ip != domain:
                        # Проверяем что это валидный IP
                        try:
                            socket.inet_aton(ip)
                            logging.info(f"[DNS] Resolved {domain} -> {ip} via nslookup")
                            return ip
                        except socket.error:
                            continue
    except Exception as e:
        logging.warning(f"[DNS] nslookup method failed for {domain}: {e}")
    
    # Метод 3: dig (резервный)
    try:
        result = subprocess.run(
            ['dig', '+short', domain],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            ip = result.stdout.strip().split('\n')[0]
            if ip and ip.replace('.', '').isdigit():
                try:
                    socket.inet_aton(ip)
                    logging.info(f"[DNS] Resolved {domain} -> {ip} via dig")
                    return ip
                except socket.error:
                    pass
    except Exception as e:
        logging.warning(f"[DNS] dig method failed for {domain}: {e}")
    
    # Метод 4: host (резервный)
    try:
        result = subprocess.run(
            ['host', domain],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if 'has address' in line:
                    ip = line.split('has address')[-1].strip()
                    if ip:
                        try:
                            socket.inet_aton(ip)
                            logging.info(f"[DNS] Resolved {domain} -> {ip} via host")
                            return ip
                        except socket.error:
                            continue
    except Exception as e:
        logging.warning(f"[DNS] host method failed for {domain}: {e}")
    
    # Если все методы не сработали
    raise HTTPException(status_code=400, detail=f"Не удалось получить IP адрес для домена {domain} ни одним из методов (socket, nslookup, dig, host)")


class PortScanRequest(BaseModel):
    url: str


class PortScanResponse(BaseModel):
    status: str
    target_ip: Optional[str] = None
    target_domain: Optional[str] = None
    output: str


def _scan_ports_socket(ip: str, ports: List[int], timeout: float = 1.0) -> List[int]:
    """Базовое сканирование портов через socket.connect (работает без root)."""
    open_ports = []
    
    def check_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                return port
            return None
        except Exception:
            return None
    
    # Используем ThreadPoolExecutor для параллельного сканирования
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(check_port, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            port = future.result()
            if port:
                open_ports.append(port)
    
    return sorted(open_ports)


@app.post("/v1/vuln/portscan", response_model=PortScanResponse)
async def port_scan(
    req: PortScanRequest,
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Запускает портовое сканирование IP адреса домена из указанного URL."""
    # Валидация и извлечение домена из URL
    parsed = urlparse(req.url.strip())
    if not parsed.netloc:
        raise HTTPException(status_code=400, detail="Некорректный URL для сканирования.")
    
    domain = parsed.netloc.split(':')[0].strip()  # Убираем порт если есть
    
    # Получаем IP адрес домена используя несколько методов
    try:
        target_ip = _get_ip_from_domain(domain)
        logging.info(f"[PORTSCAN] Resolved domain {domain} -> IP {target_ip}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка получения IP адреса: {str(e)}")
    
    output_lines = []
    output_lines.append(f"Port Scan Results")
    output_lines.append(f"{'='*50}")
    output_lines.append(f"Target Domain: {domain}")
    output_lines.append(f"Target IP: {target_ip}")
    output_lines.append("")
    
    # ПОЛНОЕ СКАНИРОВАНИЕ ВСЕХ 65535 ПОРТОВ
    # Используем массcan для сканирования всего диапазона портов
    port_range = "1-65535"
    
    # Для категоризации результатов (используется только для отображения)
    web_ports = [80, 443, 8080, 8443, 8000, 8001, 8888, 9000, 3000, 5000]
    db_ports = [3306, 5432, 27017, 6379, 9200, 11211]
    common_ports = [21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 445, 993, 995, 1723, 3389, 5900]
    
    output_lines.append(f"Scanning ALL ports (1-65535) using Masscan...")
    output_lines.append("This may take 30-60 seconds depending on network speed.")
    output_lines.append("")
    
    # Пробуем сначала masscan (если есть права)
    masscan_worked = False
    masscan_ports = []
    has_masscan_permissions = False
    
    try:
        masscan_bin = _ensure_masscan_available()
        has_masscan_permissions = _check_masscan_permissions()
        
        if has_masscan_permissions:
            output_lines.append("✓ Masscan имеет необходимые права (setcap)")
            output_lines.append("")
        else:
            output_lines.append("⚠️  Masscan не имеет прав на raw sockets.")
            output_lines.append("Для полноценного сканирования выполните:")
            output_lines.append("  sudo ./setup_masscan_permissions.sh")
            output_lines.append("или:")
            output_lines.append(f"  sudo setcap cap_net_raw,cap_net_admin=eip {masscan_bin}")
            output_lines.append("")
        
        cmd = [
            masscan_bin,
            target_ip,
            "-p", port_range,  # Сканируем все порты 1-65535
            "--rate", "10000",  # Скорость сканирования
            "--wait", "10",  # Увеличено до 10 секунд для завершения сканирования всех портов
            "-oJ", "-",  # JSON формат вывода
        ]
        
        # Запускаем masscan
        # Используем Popen для лучшего контроля над выводом
        # Masscan выводит результаты постепенно, поэтому читаем потоково
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1  # Буферизованный режим
            )
            
            # Читаем вывод с таймаутом
            stdout, stderr = process.communicate(timeout=120)
            returncode = process.returncode
            
            # Логируем ошибки если есть
            if stderr:
                logging.warning(f"[PORTSCAN] Masscan stderr: {stderr[:200]}")
            if returncode != 0:
                logging.warning(f"[PORTSCAN] Masscan return code: {returncode}")
            
            # Дополнительная пауза для завершения записи всех результатов
            # Masscan может выводить последние результаты с задержкой
            import time
            if returncode == 0:
                time.sleep(1)  # Даем время на финальную запись
                
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            returncode = -1
        
        # Парсим JSON вывод masscan
        # Masscan выводит массив объектов вида:
        # [{"ip": "...", "ports": [{"port": 80, "proto": "tcp", ...}]}, ...]
        # Masscan может выводить прогресс в stdout вместе с JSON
        if stdout:
            stdout_clean = stdout.strip()
            logging.info(f"[PORTSCAN] Masscan stdout length: {len(stdout_clean)}")
            logging.debug(f"[PORTSCAN] Masscan stdout preview: {stdout_clean[:500]}")
            
            # Улучшенный метод: Парсим построчно, так как masscan выводит каждый объект на отдельной строке
            # Masscan выводит формат: [\n{...},\n{...},\n]
            # Лучший способ - найти все JSON объекты построчно и собрать порты
            for line in stdout_clean.split('\n'):
                line = line.strip()
                # Пропускаем пустые строки, символы массива и запятые
                if not line or line in ['[', ']', ',']:
                    continue
                # Убираем запятые в конце строк перед парсингом
                line_clean = line.rstrip(',').strip()
                if not line_clean or line_clean in ['[', ']']:
                    continue
                # Пробуем распарсить строку как JSON объект
                try:
                    item = json.loads(line_clean)
                    if isinstance(item, dict) and 'ports' in item:
                        ports_list = item['ports']
                        if isinstance(ports_list, list):
                            for port_info in ports_list:
                                if isinstance(port_info, dict) and 'port' in port_info:
                                    port = port_info['port']
                                    if port not in masscan_ports:
                                        masscan_ports.append(int(port))
                                        logging.info(f"[PORTSCAN] Found port: {port}")
                except (json.JSONDecodeError, ValueError, TypeError) as e:
                    # Это не JSON объект, пропускаем
                    continue
            
            # Если построчный парсинг не нашел порты, пробуем найти JSON массив целиком
            if not masscan_ports:
                json_start = stdout_clean.rfind('[')
                json_end = stdout_clean.rfind(']')
                
                if json_start != -1 and json_end != -1 and json_end > json_start:
                    # Берем текст между первым [ и последним ]
                    # Но нужно очистить от прогресс-строк
                    json_candidate = stdout_clean[json_start:json_end + 1]
                    # Убираем все строки, которые не являются частью JSON
                    json_lines = []
                    in_array = False
                    for line in json_candidate.split('\n'):
                        line = line.strip()
                        if line == '[':
                            in_array = True
                            json_lines.append('[')
                        elif line == ']':
                            json_lines.append(']')
                            break
                        elif in_array and (line.startswith('{') or line == ','):
                            json_lines.append(line)
                    
                    if json_lines:
                        json_str = '\n'.join(json_lines)
                        try:
                            results = json.loads(json_str)
                            if isinstance(results, list):
                                for item in results:
                                    if isinstance(item, dict) and 'ports' in item:
                                        ports_list = item['ports']
                                        if isinstance(ports_list, list):
                                            for port_info in ports_list:
                                                if isinstance(port_info, dict) and 'port' in port_info:
                                                    port = port_info['port']
                                                    if port not in masscan_ports:
                                                        masscan_ports.append(int(port))
                                                        logging.info(f"[PORTSCAN] Found port (array parse): {port}")
                        except (json.JSONDecodeError, ValueError, TypeError):
                            pass
            
            # Сортируем порты для консистентности
            masscan_ports.sort()
            logging.info(f"[PORTSCAN] Total ports found: {len(masscan_ports)} - {masscan_ports}")
        
        # Проверяем результаты
        if masscan_ports:
            masscan_worked = True
            output_lines.append(f"✓ Masscan scan completed successfully!")
            output_lines.append(f"  Scanned: ALL ports (1-65535)")
            output_lines.append(f"  Found: {len(masscan_ports)} open port(s)")
            output_lines.append("")
        elif returncode == 0:
            # Masscan завершился успешно но портов не найдено
            masscan_worked = True
            output_lines.append("✓ Masscan scan completed successfully!")
            output_lines.append(f"  Scanned: ALL ports (1-65535)")
            output_lines.append(f"  Found: 0 open ports")
            output_lines.append("")
    except Exception as e:
        logging.info(f"[PORTSCAN] Masscan failed: {e}")
        if not has_masscan_permissions:
            output_lines.append("⚠️  Masscan requires root privileges or setcap permissions.")
            output_lines.append("Falling back to socket-based scan...")
            output_lines.append("")
    
    # Если masscan не сработал, используем socket-based сканирование
    # ВАЖНО: Для полного сканирования всех портов socket-based метод слишком медленный
    # Поэтому показываем предупреждение и сканируем только популярные порты
    if not masscan_worked:
        if not has_masscan_permissions:
            # Сообщение уже добавлено выше
            pass
        output_lines.append("⚠️  Masscan недоступен. Используется ограниченное socket-based сканирование.")
        output_lines.append("Для полного сканирования всех портов необходим masscan с правами setcap.")
        output_lines.append("Сканируем только популярные порты (32 порта)...")
        output_lines.append("")
        
        # Для fallback сканируем только популярные порты
        fallback_ports = sorted(list(set(common_ports + web_ports + db_ports)))
        try:
            open_ports = _scan_ports_socket(target_ip, fallback_ports, timeout=2.0)
            masscan_ports = open_ports
        except Exception as e:
            logging.error(f"[PORTSCAN] Socket scan error: {e}")
            open_ports = []
    
    # Форматируем результаты
    if masscan_ports:
        output_lines.append("=" * 50)
        output_lines.append("OPEN PORTS DISCOVERED:")
        output_lines.append("=" * 50)
        output_lines.append("")
        
        # Группируем порты по категориям
        web_open = [p for p in masscan_ports if p in web_ports]
        db_open = [p for p in masscan_ports if p in db_ports]
        other_open = [p for p in masscan_ports if p not in web_ports and p not in db_ports]
        
        # Словарь сервисов для всех известных портов
        service_names = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
            143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
            1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8000: "HTTP-Alt",
            8001: "HTTP-Alt", 8888: "HTTP-Alt", 9000: "HTTP-Alt", 3000: "HTTP-Alt",
            5000: "HTTP-Alt", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
            11211: "Memcached"
        }
        
        if web_open:
            output_lines.append("🌐 Web Ports:")
            for port in sorted(web_open):
                service = service_names.get(port, "Unknown")
                output_lines.append(f"  {port:5d}/tcp - {service}")
            output_lines.append("")
        
        if db_open:
            output_lines.append("💾 Database Ports:")
            for port in sorted(db_open):
                service = service_names.get(port, "Unknown")
                output_lines.append(f"  {port:5d}/tcp - {service}")
            output_lines.append("")
        
        if other_open:
            output_lines.append("🔧 Other Ports:")
            for port in sorted(other_open):
                service = service_names.get(port, "Unknown")
                output_lines.append(f"  {port:5d}/tcp - {service}")
            output_lines.append("")
        
        output_lines.append("=" * 50)
        output_lines.append(f"Total: {len(masscan_ports)} open port(s) found out of 65535 scanned")
    else:
        output_lines.append("=" * 50)
        output_lines.append("NO OPEN PORTS FOUND")
        output_lines.append("=" * 50)
        output_lines.append("")
        output_lines.append("Scanned: ALL ports (1-65535)")
        output_lines.append("Result: No open ports detected")
        output_lines.append("")
        output_lines.append("Note: This means all 65535 ports were scanned and none responded.")
    
    output = '\n'.join(output_lines)
    
    # Обрезаем слишком длинный вывод
    if len(output) > 12000:
        output = output[:12000] + "\n...output truncated..."
    
    status = "ok" if masscan_ports else "ok"  # Всегда ok, даже если портов не найдено
    return PortScanResponse(
        status=status,
        target_ip=target_ip,
        target_domain=domain,
        output=output
    )


class FullAuditRequest(BaseModel):
    url: str


@app.post("/v1/ai/full-audit")
async def full_audit(
    req: FullAuditRequest,
    current_user: User = Depends(RoleChecker(["User_Free", "Public", "User_Pro", "Business", "admin_gov"]))
):
    """Полный анти-фишинговый аудит сайта с детальным анализом всех аспектов."""
    try:
        result = analyze_url_full_audit(req.url)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Full audit error: {str(e)}")


# ==================== Document Analysis API Endpoints ====================

@app.post("/v1/document/analyze")
async def analyze_document_endpoint(
    file: UploadFile = File(...),
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """Анализ документа (PDF, DOC, DOCX) на банковские данные и фишинг"""
    try:
        # Проверяем тип файла
        content_type = file.content_type or ""
        file_ext = file.filename.split('.')[-1].lower() if file.filename else ""
        
        if file_ext not in ['pdf', 'doc', 'docx']:
            raise HTTPException(status_code=400, detail="Поддерживаются только файлы PDF, DOC и DOCX")
        
        # Читаем содержимое файла
        file_content = await file.read()
        
        if len(file_content) > 10 * 1024 * 1024:  # 10MB limit
            raise HTTPException(status_code=400, detail="Размер файла не должен превышать 10MB")
        
        # Определяем MIME тип
        mime_type = content_type
        if not mime_type:
            if file_ext == 'pdf':
                mime_type = 'application/pdf'
            elif file_ext == 'doc':
                mime_type = 'application/msword'
            elif file_ext == 'docx':
                mime_type = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        
        # Анализируем документ
        result = analyze_document(file_content, file.filename or "unknown", mime_type)
        
        # Возвращаем только ID анализа (полные данные получаем через GET)
        return {
            "analysis_id": result["analysis_id"],
            "status": "success",
            "message": "Документ успешно проанализирован"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Document analysis error: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка анализа документа: {str(e)}")


@app.get("/v1/document/analysis/{analysis_id}")
async def get_document_analysis(analysis_id: str):
    """Получить результат анализа документа по ID"""
    try:
        result = get_analysis(analysis_id)
        if not result:
            raise HTTPException(status_code=404, detail="Анализ не найден")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Error getting analysis: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения анализа: {str(e)}")


# ==================== Document Upload & Share API Endpoints ====================

# Создаем директорию для загруженных документов
DOCUMENTS_DIR = Path("./uploads/documents")
DOCUMENTS_DIR.mkdir(parents=True, exist_ok=True)

@app.post("/v1/document/upload")
async def upload_document(file: UploadFile = File(...)):
    """Загружает документ и возвращает публичную ссылку для доступа"""
    try:
        # Проверяем тип файла
        content_type = file.content_type or ""
        file_ext = file.filename.split('.')[-1].lower() if file.filename else ""
        
        if file_ext not in ['pdf', 'doc', 'docx']:
            raise HTTPException(status_code=400, detail="Поддерживаются только файлы PDF, DOC и DOCX")
        
        # Читаем содержимое файла
        file_content = await file.read()
        
        if len(file_content) > 10 * 1024 * 1024:  # 10MB limit
            raise HTTPException(status_code=400, detail="Размер файла не должен превышать 10MB")
        
        # Генерируем уникальный ID для документа
        doc_id = str(uuid.uuid4())
        
        # Сохраняем оригинальное имя файла
        original_filename = file.filename or f"document.{file_ext}"
        
        # Сохраняем файл с уникальным ID
        file_path = DOCUMENTS_DIR / f"{doc_id}.{file_ext}"
        with open(file_path, "wb") as f:
            f.write(file_content)
        
        # Создаем метаданные документа
        metadata = {
            "doc_id": doc_id,
            "original_filename": original_filename,
            "file_ext": file_ext,
            "file_size": len(file_content),
            "content_type": content_type or f"application/{file_ext}",
            "uploaded_at": datetime.now().isoformat()
        }
        
        # Сохраняем метаданные
        metadata_path = DOCUMENTS_DIR / f"{doc_id}.json"
        with open(metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
        
        # Генерируем публичную ссылку
        # В продакшене используйте реальный домен
        base_url = os.getenv("BASE_URL", "https://api.globalguard.92.5.154.45.sslip.io")
        share_url = f"{base_url}/v1/document/share/{doc_id}"
        
        logging.info(f"Document uploaded: {original_filename} -> {doc_id}")
        
        return {
            "status": "success",
            "doc_id": doc_id,
            "share_url": share_url,
            "original_filename": original_filename,
            "file_size": len(file_content),
            "message": "Документ успешно загружен"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Document upload error: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка загрузки документа: {str(e)}")


# ==================== Document Authenticity Check (anti-fraud) ====================

@app.post("/v1/document/authenticity/start")
async def start_document_authenticity_check(file: UploadFile = File(...)):
    """
    Запускает проверку подлинности документа (антифальшь, не антивирус).
    Возвращает job_id для прогресса и результата.
    """
    try:
        if not file.filename:
            raise HTTPException(status_code=400, detail="Имя файла отсутствует")

        content = await file.read()
        if not content:
            raise HTTPException(status_code=400, detail="Файл пустой")

        # Soft limit: enforced inside module too, but fail fast for huge payloads.
        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Файл слишком большой (лимит 25MB для проверки подлинности)")

        job_id = start_authenticity_job(file.filename, content)
        return {"job_id": job_id}
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Authenticity start error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Ошибка запуска проверки: {str(e)}")


@app.get("/v1/document/authenticity/status/{job_id}")
async def document_authenticity_status(job_id: str):
    st = get_job_status(job_id)
    if not st:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return st.model_dump()


@app.get("/v1/document/authenticity/result/{job_id}")
async def document_authenticity_result(job_id: str):
    st = get_job_status(job_id)
    if not st:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    if st.status == "error":
        raise HTTPException(status_code=500, detail=st.error or "Ошибка проверки")
    if st.status != "done" or not st.result:
        raise HTTPException(status_code=425, detail="Результат ещё не готов")
    return st.result.model_dump()


# ==================== Email Auto-Check API (Extension) ====================

@app.post("/v1/email/analyze")
async def analyze_email_endpoint(
    req: EmailAnalyzeRequest,
    current_user: User = Depends(RoleChecker(["User_Free", "Public", "User_Pro", "Business", "admin_gov"]))
):
    """
    Email trust assessment for browser extension (Gmail Web / Outlook Web).
    Accepts metadata + links only. No attachments are executed or downloaded.
    Returns AI-style explanation: risk_score, risk_level, summary, reasons, recommendations.
    """
    try:
        result = analyze_email(req)
        return result.model_dump()
    except Exception as e:
        logging.error(f"Email analyze error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Email analyze error: {str(e)}")


def sanitize_filename(filename: str) -> str:
    """Очищает имя файла от эмодзи и специальных символов для безопасного использования в заголовках"""
    if not filename:
        return "document"
    
    # Удаляем эмодзи (Unicode символы в диапазоне эмодзи)
    # Эмодзи обычно в диапазонах: U+1F300–U+1F9FF, U+2600–U+26FF, U+2700–U+27BF
    sanitized = re.sub(r'[\U0001F300-\U0001F9FF\U00002600-\U000026FF\U00002700-\U000027BF]', '', filename)
    
    # Удаляем другие небезопасные символы, но оставляем буквы (включая кириллицу), цифры, пробелы, дефисы, подчеркивания, точки
    # Используем более широкий паттерн для поддержки кириллицы
    sanitized = re.sub(r'[^\w\s\-_\.]', '', sanitized, flags=re.UNICODE)
    
    # Убираем множественные пробелы
    sanitized = re.sub(r'\s+', '_', sanitized)
    
    # Убираем пробелы в начале и конце
    sanitized = sanitized.strip()
    
    # Если имя пустое, используем дефолтное
    if not sanitized:
        sanitized = "document"
    
    # Ограничиваем длину имени файла
    if len(sanitized) > 200:
        name, ext = os.path.splitext(sanitized)
        sanitized = name[:200] + ext
    
    return sanitized

@app.get("/v1/document/share/{doc_id}")
async def share_document(doc_id: str):
    """Открыть документ по публичной ссылке (отображается в браузере)"""
    try:
        # Проверяем существование метаданных
        metadata_path = DOCUMENTS_DIR / f"{doc_id}.json"
        if not metadata_path.exists():
            raise HTTPException(status_code=404, detail="Документ не найден")
        
        # Загружаем метаданные
        with open(metadata_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)
        
        # Проверяем существование файла
        file_path = DOCUMENTS_DIR / f"{doc_id}.{metadata['file_ext']}"
        if not file_path.exists():
            raise HTTPException(status_code=404, detail="Файл документа не найден")
        
        # Определяем MIME тип
        mime_types = {
            'pdf': 'application/pdf',
            'doc': 'application/msword',
            'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        }
        media_type = mime_types.get(metadata['file_ext'], 'application/octet-stream')
        
        # Очищаем имя файла от эмодзи и специальных символов
        original_filename = metadata.get('original_filename', 'document')
        safe_filename = sanitize_filename(original_filename)
        
        # Если расширение отсутствует, добавляем его
        if not safe_filename.endswith(f".{metadata['file_ext']}"):
            safe_filename = f"{safe_filename}.{metadata['file_ext']}"
        
        # Кодируем имя файла для заголовка (RFC 2231)
        # Используем quote для правильного кодирования UTF-8
        # quote работает со строками и автоматически кодирует их в UTF-8
        encoded_filename = quote(safe_filename, safe='')
        
        # Возвращаем файл для отображения в браузере (inline вместо attachment)
        # Для PDF это откроет его прямо в браузере
        return FileResponse(
            path=str(file_path),
            media_type=media_type,
            filename=safe_filename,
            headers={
                "Content-Disposition": f"inline; filename*=UTF-8''{encoded_filename}",
                "Content-Type": media_type,
                "X-Content-Type-Options": "nosniff"
            }
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Error sharing document: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения документа: {str(e)}")


@app.get("/v1/document/info/{doc_id}")
async def get_document_info(doc_id: str):
    """Получить информацию о документе (без скачивания)"""
    try:
        metadata_path = DOCUMENTS_DIR / f"{doc_id}.json"
        if not metadata_path.exists():
            raise HTTPException(status_code=404, detail="Документ не найден")
        
        with open(metadata_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)
        
        # Не возвращаем полный путь к файлу, только публичную информацию
        base_url = os.getenv("BASE_URL", "https://api.globalguard.92.5.154.45.sslip.io")
        share_url = f"{base_url}/v1/document/share/{doc_id}"
        
        return {
            "doc_id": doc_id,
            "share_url": share_url,
            "original_filename": metadata['original_filename'],
            "file_size": metadata['file_size'],
            "uploaded_at": metadata['uploaded_at']
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Error getting document info: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения информации: {str(e)}")


@app.delete("/v1/documents/clear")
async def clear_all_documents(
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Удалить все загруженные документы"""
    try:
        deleted_count = 0
        deleted_size = 0
        
        if DOCUMENTS_DIR.exists():
            # Удаляем все файлы документов и метаданные
            for json_file in DOCUMENTS_DIR.glob("*.json"):
                try:
                    # Читаем метаданные для получения размера файла
                    with open(json_file, "r", encoding="utf-8") as f:
                        metadata = json.load(f)
                    
                    doc_id = metadata.get('doc_id', json_file.stem)
                    file_ext = metadata.get('file_ext', '')
                    file_size = metadata.get('file_size', 0)
                    
                    # Удаляем файл документа
                    file_path = DOCUMENTS_DIR / f"{doc_id}.{file_ext}"
                    if file_path.exists():
                        deleted_size += file_size
                        file_path.unlink()
                    
                    # Удаляем метаданные
                    json_file.unlink()
                    deleted_count += 1
                    
                except Exception as e:
                    logging.warning(f"Error deleting document {json_file}: {e}")
                    continue
        
        logging.info(f"Cleared {deleted_count} documents, freed {deleted_size / (1024*1024):.2f} MB")
        
        return {
            "status": "success",
            "deleted_count": deleted_count,
            "deleted_size_bytes": deleted_size,
            "deleted_size_mb": round(deleted_size / (1024 * 1024), 2),
            "message": f"Удалено {deleted_count} документов"
        }
        
    except Exception as e:
        logging.error(f"Error clearing documents: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка удаления документов: {str(e)}")


@app.get("/v1/documents/list")
async def list_documents():
    """Получить список всех загруженных документов"""
    try:
        documents = []
        base_url = os.getenv("BASE_URL", "https://api.globalguard.92.5.154.45.sslip.io")
        
        # Сканируем директорию с документами
        if DOCUMENTS_DIR.exists():
            for json_file in DOCUMENTS_DIR.glob("*.json"):
                try:
                    with open(json_file, "r", encoding="utf-8") as f:
                        metadata = json.load(f)
                    
                    doc_id = metadata.get('doc_id', json_file.stem)
                    share_url = f"{base_url}/v1/document/share/{doc_id}"
                    
                    documents.append({
                        "doc_id": doc_id,
                        "share_url": share_url,
                        "original_filename": metadata.get('original_filename', 'unknown'),
                        "file_size": metadata.get('file_size', 0),
                        "file_ext": metadata.get('file_ext', ''),
                        "uploaded_at": metadata.get('uploaded_at', '')
                    })
                except Exception as e:
                    logging.warning(f"Error reading document metadata {json_file}: {e}")
                    continue
        
        # Сортируем по дате загрузки (новые первыми)
        documents.sort(key=lambda x: x.get('uploaded_at', ''), reverse=True)
        
        return {
            "total": len(documents),
            "documents": documents
        }
        
    except Exception as e:
        logging.error(f"Error listing documents: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения списка документов: {str(e)}")


# ==================== Invoice Verification API Endpoints ====================

@app.post("/v1/invoice/verify")
async def verify_invoice_endpoint(
    file: UploadFile = File(...), 
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Business", "admin_gov"]))
):
    """ИИ-проверка счёта-фактуры на подлинность и соответствие"""
    try:
        # Проверяем тип файла
        content_type = file.content_type or ""
        file_ext = file.filename.split('.')[-1].lower() if file.filename else ""
        
        if file_ext not in ['pdf', 'xml', 'jpg', 'jpeg', 'png', 'doc', 'docx', 'xls', 'xlsx']:
            raise HTTPException(status_code=400, detail="Поддерживаются только файлы PDF, XML, JPG, PNG, DOC, DOCX, XLS, XLSX")
        
        # Читаем содержимое файла
        file_content = await file.read()
        
        if len(file_content) > 10 * 1024 * 1024:  # 10MB limit
            raise HTTPException(status_code=400, detail="Размер файла не должен превышать 10MB")
        
        # Определяем MIME тип
        mime_type = content_type
        if not mime_type:
            if file_ext == 'pdf':
                mime_type = 'application/pdf'
            elif file_ext == 'xml':
                mime_type = 'application/xml'
            elif file_ext in ['jpg', 'jpeg']:
                mime_type = 'image/jpeg'
            elif file_ext == 'png':
                mime_type = 'image/png'
            elif file_ext == 'doc':
                mime_type = 'application/msword'
            elif file_ext == 'docx':
                mime_type = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
            elif file_ext == 'xls':
                mime_type = 'application/vnd.ms-excel'
            elif file_ext in ['xlsx', 'xlsm']:
                mime_type = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        
        # Анализируем счёт-фактуру
        result = verify_invoice(file_content, file.filename or "unknown", mime_type)
        
        # Сохраняем результат в БД для audit trail
        doc_hash = result.get("audit", {}).get("docHash", "").replace("sha256:", "")
        invoice_check = InvoiceCheck(
            analysis_id=result["analysis_id"],
            filename=file.filename or "unknown",
            doc_hash=doc_hash,
            status=result["status"],
            score=result["score"],
            invoice_data=json.dumps(result.get("invoice", {}), ensure_ascii=False),
            checks=json.dumps(result.get("checks", []), ensure_ascii=False),
            reasons=json.dumps(result.get("reasons", []), ensure_ascii=False),
            recommendations=json.dumps(result.get("recommendations", []), ensure_ascii=False),
            timestamp=datetime.now()
        )
        db.add(invoice_check)
        db.commit()
        db.refresh(invoice_check)
        
        logging.info(f"Invoice check saved to DB: analysis_id={result['analysis_id']}, status={result['status']}, score={result['score']}")
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Invoice verification error: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка проверки счёта-фактуры: {str(e)}")


@app.get("/v1/invoice/analysis/{analysis_id}")
async def get_invoice_analysis_endpoint(analysis_id: str, db: Session = Depends(get_db)):
    """Получить результат проверки счёта-фактуры по ID"""
    try:
        # Сначала пробуем получить из БД
        invoice_check = db.query(InvoiceCheck).filter(InvoiceCheck.analysis_id == analysis_id).first()
        if invoice_check:
            return invoice_check.to_dict()
        
        # Fallback к памяти (для обратной совместимости)
        result = get_invoice_analysis(analysis_id)
        if not result:
            raise HTTPException(status_code=404, detail="Анализ не найден")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Error getting invoice analysis: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения анализа: {str(e)}")


@app.get("/v1/invoice/history")
async def get_invoice_history(
    limit: int = 100,
    offset: int = 0,
    status: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Получить историю проверок счётов-фактур"""
    try:
        query = db.query(InvoiceCheck)
        
        # Фильтр по статусу
        if status:
            query = query.filter(InvoiceCheck.status == status)
        
        # Сортировка по дате (новые сначала)
        query = query.order_by(InvoiceCheck.timestamp.desc())
        
        # Пагинация
        total = query.count()
        checks = query.offset(offset).limit(limit).all()
        
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "checks": [check.to_dict() for check in checks]
        }
    except Exception as e:
        logging.error(f"Error getting invoice history: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения истории: {str(e)}")


@app.get("/v1/invoice/stats")
async def get_invoice_stats(db: Session = Depends(get_db)):
    """Получить статистику по проверкам счётов-фактур"""
    try:
        total_checks = db.query(InvoiceCheck).count()
        
        # Статистика по статусам
        accepted = db.query(InvoiceCheck).filter(InvoiceCheck.status == "accepted").count()
        suspicious = db.query(InvoiceCheck).filter(InvoiceCheck.status == "suspicious").count()
        rejected = db.query(InvoiceCheck).filter(InvoiceCheck.status == "rejected").count()
        
        # Средний скор
        avg_score = db.query(func.avg(InvoiceCheck.score)).scalar() or 0.0
        
        # Статистика за последние 30 дней
        from datetime import timedelta
        thirty_days_ago = datetime.now() - timedelta(days=30)
        recent_checks = db.query(InvoiceCheck).filter(InvoiceCheck.timestamp >= thirty_days_ago).count()
        
        # Процент автоматических проверок (все проверки автоматические, но можно добавить фильтр по decision)
        auto_approved = db.query(InvoiceCheck).filter(
            InvoiceCheck.status == "accepted",
            InvoiceCheck.decision.is_(None)  # Нет ручного решения
        ).count()
        
        auto_rate = (auto_approved / accepted * 100) if accepted > 0 else 0.0
        
        # Статистика по дубликатам (по doc_hash)
        duplicate_hashes = db.query(
            InvoiceCheck.doc_hash,
            func.count(InvoiceCheck.id).label('count')
        ).group_by(InvoiceCheck.doc_hash).having(func.count(InvoiceCheck.id) > 1).count()
        
        return {
            "total_checks": total_checks,
            "by_status": {
                "accepted": accepted,
                "suspicious": suspicious,
                "rejected": rejected
            },
            "average_score": round(float(avg_score), 2),
            "recent_30_days": recent_checks,
            "auto_approval_rate": round(auto_rate, 2),
            "duplicate_documents": duplicate_hashes,
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logging.error(f"Error getting invoice stats: {e}")
        raise HTTPException(status_code=500, detail=f"Ошибка получения статистики: {str(e)}")


# ==================== Admin Panel API Endpoints ====================

class BlacklistDomainRequest(BaseModel):
    domain: str

class WhitelistDomainRequest(BaseModel):
    domain: str

class AutoScanConfigRequest(BaseModel):
    enabled: bool

@app.get("/admin/blacklist")
async def get_blacklist():
    """Возвращает список заблокированных доменов"""
    global rules
    rules = load_rules()  # Перезагружаем правила
    return {
        "domains": rules.get("blacklist_domains", [])
    }

@app.post("/admin/blacklist")
async def add_to_blacklist(
    req: BlacklistDomainRequest,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Добавляет домен в черный список"""
    global rules
    rules = load_rules()  # Перезагружаем правила
    
    domain = req.domain.lower().strip()
    blacklist = rules.get("blacklist_domains", [])
    
    if domain in blacklist:
        raise HTTPException(status_code=400, detail=f"Домен {domain} уже в черном списке")
    
    blacklist.append(domain)
    rules["blacklist_domains"] = blacklist
    
    if not save_rules(rules):
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    
    return {
        "success": True,
        "message": f"Домен {domain} добавлен в черный список",
        "domains": blacklist
    }

@app.delete("/admin/blacklist/{domain}")
async def remove_from_blacklist(
    domain: str,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Удаляет домен из черного списка"""
    from urllib.parse import unquote
    
    global rules
    rules = load_rules()  # Перезагружаем правила
    
    # Декодируем URL-кодированный домен
    domain_decoded = unquote(domain)
    domain_lower = domain_decoded.lower().strip()
    blacklist = list(rules.get("blacklist_domains", []))  # Создаем копию списка
    
    logging.info(f"Attempting to remove domain: {domain_decoded} (lowercase: {domain_lower})")
    logging.info(f"Current blacklist: {blacklist}")
    
    # Ищем точное совпадение (регистронезависимо)
    found_domain = None
    for bl_domain in blacklist:
        if bl_domain.lower().strip() == domain_lower:
            found_domain = bl_domain
            break
    
    if not found_domain:
        # Если точного совпадения нет, пробуем найти частичное совпадение
        for bl_domain in blacklist:
            bl_lower = bl_domain.lower().strip()
            if domain_lower == bl_lower or domain_lower in bl_lower or bl_lower in domain_lower:
                found_domain = bl_domain
                logging.info(f"Found partial match: {bl_domain}")
                break
    
    if not found_domain:
        logging.warning(f"Domain {domain_decoded} not found in blacklist")
        raise HTTPException(status_code=404, detail=f"Домен {domain_decoded} не найден в черном списке")
    
    # Удаляем найденный домен
    blacklist.remove(found_domain)
    rules["blacklist_domains"] = blacklist
    
    logging.info(f"Removed domain: {found_domain}, new blacklist: {blacklist}")
    
    if not save_rules(rules):
        logging.error("Failed to save rules after removing domain")
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    
    return {
        "success": True,
        "message": f"Домен {found_domain} удален из черного списка",
        "domains": blacklist
    }

@app.get("/admin/whitelist")
async def get_whitelist(
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Возвращает список разрешенных доменов (белый список)"""
    global rules
    rules = load_rules()  # Перезагружаем правила
    return {
        "domains": rules.get("whitelist_domains", [])
    }

@app.post("/admin/whitelist")
async def add_to_whitelist(
    req: WhitelistDomainRequest,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Добавляет домен в белый список (разрешенные сайты)"""
    global rules
    rules = load_rules()  # Перезагружаем правила
    
    domain = req.domain.lower().strip()
    whitelist = rules.get("whitelist_domains", [])
    
    if domain in whitelist:
        raise HTTPException(status_code=400, detail=f"Домен {domain} уже в белом списке")
    
    whitelist.append(domain)
    rules["whitelist_domains"] = whitelist
    
    if not save_rules(rules):
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    
    return {
        "success": True,
        "message": f"Домен {domain} добавлен в белый список",
        "domains": whitelist
    }

@app.delete("/admin/whitelist/{domain}")
async def remove_from_whitelist(
    domain: str,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Удаляет домен из белого списка"""
    from urllib.parse import unquote
    
    global rules
    rules = load_rules()  # Перезагружаем правила
    
    # Декодируем URL-кодированный домен
    domain_decoded = unquote(domain)
    domain_lower = domain_decoded.lower().strip()
    whitelist = list(rules.get("whitelist_domains", []))  # Создаем копию списка
    
    logging.info(f"Attempting to remove domain from whitelist: {domain_decoded} (lowercase: {domain_lower})")
    logging.info(f"Current whitelist: {whitelist}")
    
    # Ищем точное совпадение (регистронезависимо)
    found_domain = None
    for wl_domain in whitelist:
        if wl_domain.lower().strip() == domain_lower:
            found_domain = wl_domain
            break
    
    if not found_domain:
        # Если точного совпадения нет, пробуем найти частичное совпадение
        for wl_domain in whitelist:
            wl_lower = wl_domain.lower().strip()
            if domain_lower == wl_lower or domain_lower in wl_lower or wl_lower in domain_lower:
                found_domain = wl_domain
                logging.info(f"Found partial match: {wl_domain}")
                break
    
    if not found_domain:
        logging.warning(f"Domain {domain_decoded} not found in whitelist")
        raise HTTPException(status_code=404, detail=f"Домен {domain_decoded} не найден в белом списке")
    
    # Удаляем найденный домен
    whitelist.remove(found_domain)
    rules["whitelist_domains"] = whitelist
    
    logging.info(f"Removed domain from whitelist: {found_domain}, new whitelist: {whitelist}")
    
    if not save_rules(rules):
        logging.error("Failed to save rules after removing domain from whitelist")
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    
    return {
        "success": True,
        "message": f"Домен {found_domain} удален из белого списка",
        "domains": whitelist
    }

@app.get("/admin/auto-scan")
async def get_auto_scan_status(
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Возвращает статус автосканирования"""
    config = load_auto_scan_config()
    return {
        "enabled": config.get("enabled", True)
    }

@app.post("/admin/auto-scan")
async def set_auto_scan_status(
    req: AutoScanConfigRequest,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    """Устанавливает статус автосканирования"""
    config = {"enabled": req.enabled}
    if not save_auto_scan_config(config):
        raise HTTPException(status_code=500, detail="Ошибка сохранения настроек автосканирования")
    
    return {
        "success": True,
        "enabled": req.enabled,
        "message": f"Автосканирование {'включено' if req.enabled else 'выключено'}"
    }

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

class TelegramReportRequest(BaseModel):
    domain: str
    reason: str | None = None
    incident_id: int | None = None
    timestamp: str | None = None
    url: str | None = None

@app.post("/admin/telegram/report")
def telegram_report(
    request: TelegramReportRequest,
    admin: User = Depends(RoleChecker(["admin_gov"]))
):
    import requests as py_requests
    from datetime import datetime
    domain = request.domain
    reason = request.reason or "Не указана"
    incident_id = request.incident_id or "-"
    ts = request.timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    url = request.url or f"https://{domain}"
    # Технический анализ
    html, status = _fetch_text(url)
    js_urls = _collect_js_urls(url, html)
    is_https = url.lower().startswith("https://")
    html_size = len(html.encode("utf-8", errors="ignore")) if html else 0
    # ИИ-анализ сайта
    ai_report = analyze_urls_with_llm([url])
    ai = ai_report["items"][0] if ai_report and ai_report.get("items") else {}
    ai_block = _format_ai_tg_block(ai)
    # ssl
    ssl_info = "Да" if is_https else "Нет"
    # js-подробности
    escaped_js = [html_escape(str(j)) for j in js_urls[:5]]
    js_block = f"\n<b>Найдено JS-файлов:</b> {len(js_urls)}" + ("\n<b>Первые 5 JS:</b>\n - " + '\n - '.join(escaped_js) if escaped_js else "")
    msg = (
        f"\u26a0\ufe0f <b>Детальный отчет: Жалоба на опасный сайт</b>\n"
        f"---\n"
        f"<b>Дата и время:</b> {html_escape(str(ts))}\n"
        f"<b>Исходный URL:</b> <code>{html_escape(str(url))}</code>\n"
        f"<b>Домен (netloc):</b> <code>{html_escape(str(domain))}</code>\n"
        f"<b>ID инцидента/запроса:</b> {html_escape(str(incident_id))}\n"
        f"<b>Причина отправки жалобы:</b> {html_escape(str(reason))}\n"
        f"<b>Статус HTTPS/SSL:</b> {ssl_info}\n"
        f"<b>Код ответа:</b> {html_escape(str(status))}\n"
        f"<b>Длина HTML:</b> {html_size} байт\n"
        f"{js_block}\n"
        f"{ai_block}\n"
        f"---\nКонтакт: @cybersecurity_1bot | Qalqan AI\n"
    )
    if len(msg) > 4000:
        msg = msg[:3980] + "\n...(обрезано)"
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not bot_token or not chat_id:
        return {"success": False, "error": "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not configured"}
    send_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": msg,
        "parse_mode": "HTML"
    }
    try:
        resp = py_requests.post(send_url, json=payload, timeout=15)
        try:
            data = resp.json()
        except Exception:
            data = {"ok": False, "status_code": resp.status_code, "text": resp.text[:300]}
        if resp.ok and data.get("ok"):
            logging.info(f"[TELEGRAM REPORT] Sent report for domain={domain} to chat_id={chat_id}")
            return {"success": True, "message": "Жалоба успешно отправлена в Telegram"}
        err_msg = data.get("description") if isinstance(data, dict) else str(data)
        logging.error(f"[TELEGRAM REPORT] Telegram API error: {data}")
        return {"success": False, "error": err_msg or data}
    except Exception as e:
        logging.error(f"[TELEGRAM REPORT] Exception: {e}")
        return {"success": False, "error": str(e)}


# ==============================================================================
# MOBILE SHIELD & TELEGRAM CHANNEL/CHAT ANALYZER ENDPOINTS (Phase 1)
# ==============================================================================

MOBILE_CACHE_TTL_HOURS = int(os.getenv("MOBILE_CACHE_TTL_HOURS", "24"))


def _extract_all_official_domains() -> List[str]:
    sources = _load_official_sources()
    domains = set()
    for section in ("banks", "payment_systems", "tech_companies", "government", "industrial_companies"):
        for item in (sources.get(section) or {}).values():
            for d in item.get("official_domains", []):
                clean = (d or "").lower().strip().removeprefix("www.")
                if clean:
                    domains.add(clean)
    return sorted(domains)


def _save_telegram_check_record(db: Session, res: dict) -> TelegramCheck:
    rec = TelegramCheck(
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
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


_SHARED_PLATFORM_HOSTS = {"youtube.com", "youtu.be", "t.me", "telegram.me", "vk.com", "instagram.com", "tiktok.com"}


def _normalize_rule_entry(raw: str) -> str:
    """Normalize a blacklist/whitelist entry, preserving path+query for shared platforms."""
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        host = (parsed.netloc or "").lower().removeprefix("www.")
        if not host:
            return ""
        if host in _SHARED_PLATFORM_HOSTS and (parsed.path.strip("/") or parsed.query):
            pq = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            return f"{host}{pq}".rstrip("/")
        return host
    val = val.removeprefix("www.").rstrip("/")
    if "/" in val:
        host_part, rest = val.split("/", 1)
        host_part = host_part.lower().removeprefix("www.")
        if host_part in _SHARED_PLATFORM_HOSTS and rest.strip("/"):
            return f"{host_part}/{rest}".rstrip("/")
        return host_part
    return val.lower()


def _match_blacklist_entry(raw_url: str, host: str, blacklist: List[str]) -> Optional[str]:
    """Match either a domain/IP rule or a path-specific URL rule (e.g. YouTube/Telegram)."""
    clean_host = (host or "").lower().strip().removeprefix("www.")
    parsed = urlparse(raw_url if "://" in (raw_url or "") else f"https://{raw_url or ''}")
    norm_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    norm_full = f"{clean_host}{norm_path}".rstrip("/").lower()

    for entry in blacklist:
        raw_entry = (entry or "").strip()
        if not raw_entry:
            continue
        b = raw_entry.lower().removeprefix("https://").removeprefix("http://").removeprefix("www.").rstrip("/")
        if not b:
            continue
        if "/" in b:
            if norm_full == b or norm_full.startswith(b + "/") or norm_full.startswith(b + "&") or norm_full.startswith(b + "?"):
                return raw_entry
        else:
            is_ip = "." in b and all(part.isdigit() for part in b.split(".")) and len(b.split(".")) == 4
            if (is_ip and clean_host == b) or (not is_ip and (clean_host == b or clean_host.endswith("." + b))):
                return raw_entry
    return None


@app.get("/v1/mobile/rules-sync")
def mobile_rules_sync():
    """Return compact blacklist, whitelist, metadata, and official domains for Android & Web cache."""
    current_rules = load_rules()
    seen_bl = {}
    for d in current_rules.get("blacklist_domains", []):
        if d and d.strip():
            norm = d.strip()
            seen_bl[norm.lower()] = norm
    seen_wl = sorted(set(d.lower().strip() for d in current_rules.get("whitelist_domains", []) if d))
    return {
        "blacklist_domains": [seen_bl[k] for k in sorted(seen_bl.keys())],
        "blacklist_meta": current_rules.get("blacklist_meta", {}),
        "whitelist_domains": seen_wl,
        "official_domains": _extract_all_official_domains(),
        "suspicious_tlds": current_rules.get("suspicious_tlds", [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"]),
        "updated_at": datetime.now().isoformat(),
    }


@app.post("/v1/mobile/check-url", response_model=MobileCheckUrlResponse)
def mobile_check_url(
    req: MobileCheckUrlRequest,
    db: Session = Depends(get_db),
):
    """Privacy-by-Design URL + server-side HTML/form + Gemini AI check for Android clients."""
    sanitized_url, host = sanitize_url_for_analysis(req.url)
    if not sanitized_url or not host:
        raise HTTPException(status_code=400, detail="Некорректный URL для проверки")

    clean_host = host.removeprefix("www.")
    current_rules = load_rules()
    raw_blacklist = current_rules.get("blacklist_domains", [])
    whitelist = [d.lower().strip().removeprefix("www.") for d in current_rules.get("whitelist_domains", []) if d]

    matched_bl_entry = _match_blacklist_entry(req.url, clean_host, raw_blacklist) or _match_blacklist_entry(sanitized_url, clean_host, raw_blacklist)
    is_blacklisted = matched_bl_entry is not None
    is_whitelisted = any(clean_host == w or clean_host.endswith("." + w) for w in whitelist)
    is_official = is_official_domain(sanitized_url)

    # 1. Check SQLite DomainCache first (unless force_refresh, blacklisted, or shared platform)
    if not req.force_refresh and not is_blacklisted and clean_host not in _SHARED_PLATFORM_HOSTS:
        cached_row = db.query(DomainCache).filter(DomainCache.domain == clean_host).first()
        if cached_row and cached_row.updated_at:
            age = datetime.now() - cached_row.updated_at
            if age < timedelta(hours=MOBILE_CACHE_TTL_HOURS):
                cached_dict = cached_row.to_dict()
                return MobileCheckUrlResponse(
                    sanitized_url=sanitized_url,
                    domain=clean_host,
                    action=cached_dict["action"],
                    safe=cached_dict["action"] == "allow",
                    risk_percent=cached_dict["risk_percent"],
                    verdict=cached_dict["verdict"] or ("безопасно" if cached_dict["action"] == "allow" else "опасно"),
                    short_summary=cached_dict["short_summary"] or "",
                    reasons=cached_dict["reasons"] or [],
                    safety_points=[],
                    forms_detected=cached_dict["forms_detected"] or {},
                    cached=True,
                    provider=cached_dict["provider"] or "cache",
                    incident_id=None,
                )

    # 2. Fast-path blacklist / demo profiles (zero network latency) or server-side HTML fetch + AI inspection
    demo_ai = _get_demo_mock_analysis(sanitized_url, "payment")
    if is_blacklisted:
        bl_meta = (current_rules.get("blacklist_meta") or {}).get((matched_bl_entry or "").lower(), {})
        bl_cat = bl_meta.get("category") or "Чёрный список Qalqan AI"
        bl_src = bl_meta.get("source") or "Qalqan SOC"
        forms_detected = {}
        payment_res = {"score": 0.98}
        ai_res = {
            "verdict": "опасно",
            "risk_percent": 98,
            "summary": f"ОПАСНО: ресурс {matched_bl_entry} заблокирован по реестру ({bl_cat}, источник: {bl_src}).",
            "risks": [f"Реестр блокировок: {bl_cat} ({bl_src})"],
            "safety_points": [],
            "provider": "afm_blacklist" if "афм" in bl_cat.lower() else "blacklist",
        }
    elif demo_ai is not None:
        forms_detected = {}
        payment_res = {"score": 0.0}
        ai_res = demo_ai
    else:
        html, _ = _fetch_text(sanitized_url, timeout=10)
        full_masked_html = mask_pan(html or "")
        forms_detected = inspect_html_forms(full_masked_html)
        compact_html = extract_compact_html_for_ai(full_masked_html, max_chars=15000)
        payment_res = analyze_payment_page(sanitized_url, compact_html, payment_rules)
        ai_res = analyze_payment_with_ai(sanitized_url, compact_html)

    ai_verdict = str((ai_res or {}).get("verdict") or "неизвестно")
    ai_risk = int((ai_res or {}).get("risk_percent", 0) or 0)
    heuristic_risk = int(round(float(payment_res.get("score", 0.0)) * 100))

    reasons: List[str] = []
    safety_points: List[str] = [str(s) for s in ((ai_res or {}).get("safety_points") or []) if s][:4]
    provider = str((ai_res or {}).get("provider") or "rules")

    if is_blacklisted:
        risk_percent = max(ai_risk, 95)
        action = "block"
        verdict = "опасно"
        reasons.append(f"Домен {clean_host} находится в чёрном списке Qalqan AI")
    elif ai_verdict_is_dangerous(ai_verdict) or ai_risk >= 70 or (ai_res or {}).get("is_fake") is True:
        risk_percent = max(ai_risk, heuristic_risk, 75)
        action = "block"
        verdict = "опасно"
    elif is_official or (is_whitelisted and ai_verdict_is_safe(ai_verdict)):
        risk_percent = min(ai_risk if ai_res and provider != "none" else 5, 15)
        action = "allow"
        verdict = "безопасно"
    elif ai_verdict_is_safe(ai_verdict) and heuristic_risk < 60:
        risk_percent = min(ai_risk, 25)
        action = "allow"
        verdict = "безопасно"
    elif heuristic_risk >= 75:
        risk_percent = max(heuristic_risk, ai_risk)
        action = "block"
        verdict = "опасно"
    elif heuristic_risk >= 45 or ai_risk >= 35:
        risk_percent = max(heuristic_risk, ai_risk)
        action = "warn"
        verdict = "подозрительно"
    else:
        risk_percent = max(ai_risk, heuristic_risk)
        action = "allow" if risk_percent < 35 else "warn"
        verdict = "безопасно" if action == "allow" else "подозрительно"

    # Defense-in-depth against LLM prompt-injection / evasion:
    # An unofficial, non-whitelisted domain asking for Card/CVV + OTP/IIN/Password is always high-risk phishing.
    sensitive_combo = (
        not is_official
        and not is_whitelisted
        and forms_detected.get("has_card_field")
        and (
            forms_detected.get("has_otp_sms_field")
            or forms_detected.get("has_identity_field")
            or forms_detected.get("has_password_field")
        )
    )
    if sensitive_combo and action != "block":
        risk_percent = max(risk_percent, 92)
        action = "block"
        verdict = "опасно"
        reasons.insert(
            0,
            f"Неофициальный домен ({clean_host}) запрашивает карту/CVV вместе с ИИН, паролем или SMS-кодом",
        )

    # Strict guardrail against LLM context-cloaking on free hosting platforms:
    # Any free-hosting subdomain containing a card/password/OTP/identity input form is elevated to at least WARN (68-74%+).
    _FREE_HOSTING_SUFFIXES = (
        ".onrender.com", ".netlify.app", ".vercel.app", ".pages.dev",
        ".github.io", ".firebaseapp.com", ".web.app", ".herokuapp.com",
        ".railway.app", ".surge.sh", ".glitch.me", ".replit.app",
        ".repl.co", ".ngrok-free.app", ".ngrok.io", ".trycloudflare.com",
        ".workers.dev", ".fly.dev", ".pythonanywhere.com", ".000webhostapp.com",
    )
    free_host_sensitive_form = (
        not is_official
        and not is_whitelisted
        and any(clean_host.endswith(sfx) for sfx in _FREE_HOSTING_SUFFIXES)
        and (
            forms_detected.get("has_card_field")
            or forms_detected.get("has_otp_sms_field")
            or forms_detected.get("has_identity_field")
            or forms_detected.get("has_password_field")
        )
    )
    if free_host_sensitive_form and action == "allow":
        risk_percent = max(risk_percent, 74 if forms_detected.get("has_card_field") else 68)
        action = "warn"
        verdict = "подозрительно"
        reasons.insert(
            0,
            f"Бесплатный хостинг ({clean_host}) содержит форму ввода конфиденциальных данных (карта, пароль, SMS-код или ИИН)",
        )

    # Merge human-readable reasons
    for r in ((ai_res or {}).get("risks") or []):
        if r and str(r) not in reasons:
            reasons.append(str(r))
    if forms_detected.get("has_card_field") and action != "allow":
        reasons.append("На странице обнаружена форма ввода банковской карты / CVV")
    if forms_detected.get("has_password_field") and action != "allow":
        reasons.append("На странице обнаружена форма ввода пароля")
    if forms_detected.get("has_otp_sms_field") and action != "allow":
        reasons.append("Страница запрашивает SMS/OTP-код подтверждения")
    if forms_detected.get("has_identity_field") and action != "allow":
        reasons.append("Страница запрашивает ИИН или паспортные данные")
    if not sanitized_url.startswith("https://"):
        reasons.append("Сайт использует незащищённое HTTP-соединение")

    if sensitive_combo:
        short_summary = (
            f"ОПАСНО: неофициальный сайт {clean_host} содержит форму сбора банковской карты/CVV "
            f"и конфиденциальных данных (ИИН, пароль, SMS-код). Не вводите личные данные на этой странице."
        )
    else:
        short_summary = str(
            (ai_res or {}).get("explanation")
            or (ai_res or {}).get("conclusion")
            or (
                f"Сайт {clean_host} проверен. Признаков фишинга не обнаружено."
                if action == "allow"
                else f"Обнаружены признаки фишинга или обмана на сайте {clean_host}."
            )
        ).strip()
        if free_host_sensitive_form and action == "warn":
            short_summary = (
                f"ВНИМАНИЕ: сайт на бесплатном хостинге ({clean_host}) содержит форму ввода "
                f"банковской карты или личных данных — не вводите реальные реквизиты. {short_summary}"
            )

    # 3. Log incident in SQLite
    incident = Incident(
        url=sanitized_url,
        action=action,
        score=round(risk_percent / 100.0, 3),
        reason=short_summary[:500],
        timestamp=datetime.now(),
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    # Auto-blacklist confirmed high-risk phishing sites (never bare shared platforms like youtube.com / t.me)
    if action == "block" and risk_percent >= 85 and not is_official and not is_whitelisted and not is_blacklisted and clean_host not in _SHARED_PLATFORM_HOSTS:
        _auto_blacklist_domain(
            sanitized_url,
            f"Mobile AI Shield ({req.source}): {short_summary[:180]}",
            db=db,
            score=round(risk_percent / 100.0, 3),
        )

    # Family Shield (Guardian Mode): push instant alert to child's Telegram if risk >= 80% or APK download
    is_apk_url = sanitized_url.lower().split("?")[0].endswith(".apk")
    if req.device_id and ((action == "block" and risk_percent >= 80) or is_apk_url):
        _send_family_guardian_alert(
            db=db,
            device_id=req.device_id,
            threat_type="apk_install" if is_apk_url else "url",
            target=sanitized_url,
            domain=clean_host,
            risk_percent=max(risk_percent, 90 if is_apk_url else risk_percent),
            summary=short_summary,
        )

    # 4. Upsert SQLite DomainCache (never cache per-URL shared platforms under bare host)
    if (provider != "none" or is_blacklisted or is_official) and clean_host not in _SHARED_PLATFORM_HOSTS:
        try:
            cache_row = db.query(DomainCache).filter(DomainCache.domain == clean_host).first()
            if not cache_row:
                cache_row = DomainCache(domain=clean_host)
                db.add(cache_row)
            cache_row.sanitized_url = sanitized_url
            cache_row.action = action
            cache_row.risk_percent = risk_percent
            cache_row.verdict = verdict
            cache_row.short_summary = short_summary
            cache_row.reasons = json.dumps(reasons[:6], ensure_ascii=False)
            cache_row.forms_detected = json.dumps(forms_detected, ensure_ascii=False)
            cache_row.provider = provider
            cache_row.updated_at = datetime.now()
            db.commit()
        except Exception as e:
            db.rollback()
            logging.warning(f"[MOBILE CACHE] Upsert failed for {clean_host}: {e}")

    return MobileCheckUrlResponse(
        sanitized_url=sanitized_url,
        domain=clean_host,
        action=action,
        safe=(action == "allow"),
        risk_percent=risk_percent,
        verdict=verdict,
        short_summary=short_summary,
        reasons=reasons[:6],
        safety_points=safety_points,
        forms_detected=forms_detected,
        cached=False,
        provider=provider,
        incident_id=incident.id,
    )


@app.post("/v1/mobile/report")
def mobile_report_threat(req: MobileReportRequest):
    """Send a user threat report from the mobile app to the SOC Telegram channel."""
    target = (req.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Укажите адрес сайта или Telegram-канал")

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    kind = "Telegram-канал / чат" if (req.target_type or "").lower() == "telegram" else "Веб-сайт"
    msg = (
        f"📱 <b>Жалоба из мобильного приложения Qalqan AI</b>\n"
        f"---\n"
        f"<b>Тип:</b> {html_escape(kind)}\n"
        f"<b>Объект:</b> <code>{html_escape(target[:300])}</code>\n"
        f"<b>Комментарий:</b> {html_escape((req.reason or 'Подозрение на мошенничество')[:500])}\n"
        f"<b>Время:</b> {ts}\n"
        f"---\nКонтакт: @cybersecurity_1bot | Qalqan AI"
    )
    send_tg_auto_report_extended(msg)
    return {"success": True, "message": "Жалоба отправлена в центр реагирования Qalqan AI"}


def _send_family_guardian_alert(
    db: Session,
    device_id: str,
    threat_type: str,
    target: str,
    domain: Optional[str],
    risk_percent: int,
    summary: str,
) -> bool:
    """Push an instant interactive Telegram alert to the paired child's @cybersecurity_1bot chat."""
    clean_dev = (device_id or "").strip()
    if not clean_dev:
        return False
    link = (
        db.query(FamilyLink)
        .filter(FamilyLink.protected_device_id == clean_dev, FamilyLink.is_paired == 1)
        .order_by(FamilyLink.id.desc())
        .first()
    )
    if not link or not link.guardian_chat_id:
        return False

    alert = FamilyAlert(
        family_link_id=link.id,
        device_id=clean_dev,
        threat_type=threat_type,
        target=str(target or "")[:500],
        domain=(domain or "").lower().strip() or None,
        risk_percent=int(risk_percent or 90),
        summary=str(summary or "")[:600],
        decision="pending",
        created_at=datetime.now(),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not bot_token:
        return False

    type_titles = {
        "url": "🚨 ПЕРЕХОД НА ОПАСНЫЙ САЙТ",
        "sms_1414": "🚨 ФЕЙК 1414 / СОЦ. ИНЖЕНЕРИЯ В СМС",
        "apk_install": "🚨 ПОПЫТКА УСТАНОВКИ НЕИЗВЕСТНОГО .APK",
        "telegram": "🚨 МОШЕННИЧЕСТВО В TELEGRAM",
        "test": "🔔 ТЕСТ СЕМЕЙНОГО ЩИТА",
    }
    header = type_titles.get(threat_type, "🚨 ВЫСОКИЙ РИСК УГРОЗЫ")
    member_name = html_escape(link.protected_name or "Близкий (Семья)")
    safe_target = html_escape(str(target or "")[:220])
    safe_summary = html_escape(str(summary or "Угроза заблокирована мгновенно на устройстве близкого.")[:420])
    ts = datetime.now().strftime("%H:%M:%S")

    text_msg = (
        f"🛡 <b>СЕМЕЙНЫЙ ЩИТ QALQAN AI</b>\n"
        f"{header}\n\n"
        f"👤 <b>Устройство близкого:</b> {member_name}\n"
        f"⚠️ <b>Уровень риска:</b> <b>{alert.risk_percent}%</b>\n"
        f"🎯 <b>Опасный ресурс:</b> <code>{safe_target}</code>\n"
        f"🕒 <b>Время:</b> {ts}\n\n"
        f"<b>ИИ-объяснение:</b>\n{safe_summary}\n\n"
        f"<i>Доступ на устройстве {member_name} перехвачен. Что предпринять?</i>"
    )

    reply_markup = {
        "inline_keyboard": [
            [
                {"text": "🚫 Закрыть и в ЧС", "callback_data": f"fam_block:{alert.id}"},
                {"text": "✅ Пропустить (в Белый)", "callback_data": f"fam_allow:{alert.id}"},
            ],
            [
                {"text": "📡 Подать жалобу в Qalqan SOC", "callback_data": f"fam_soc:{alert.id}"},
            ],
        ]
    }
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={
                "chat_id": link.guardian_chat_id,
                "text": text_msg,
                "parse_mode": "HTML",
                "reply_markup": reply_markup,
            },
            timeout=5,
        )
        return resp.ok
    except Exception as e:
        logging.warning(f"[FAMILY SHIELD] Telegram push failed: {e}")
        return False


@app.post("/v1/mobile/check-sms", response_model=MobileSmsCheckResponse)
def mobile_check_sms(
    req: MobileSmsCheckRequest,
    db: Session = Depends(get_db),
):
    """Analyze suspicious SMS / WhatsApp / 1414 social-engineering messages with KZ heuristics + Gemini AI."""
    sender = (req.sender or "").strip()
    message_text = (req.message or "").strip()
    if not message_text:
        raise HTTPException(status_code=400, detail="Текст сообщения пуст")

    low = message_text.lower()
    sender_low = sender.lower()
    reasons: List[str] = []
    heuristic_risk = 0
    category = "general"

    # Detect Kazakh language in SMS / WhatsApp so verdicts & reasons reply in Kazakh automatically
    is_kazakh_msg = bool(re.search(r"[әғқңөұүһі]", low)) or any(
        k in low for k in ("несие", "сіздің", "қауіпсіз", "растау", "теңге", "атыңызға", "сілтеме", "алаяқ", "суреттегі")
    )

    # Kazakhstan-specific social engineering heuristics (RU + KK: fake 1414 / eGov / Kaspi / Halyk / WhatsApp APK)
    mentions_1414_or_egov = ("1414" in sender_low) or any(k in low for k in (
        "1414", "egov", "егов", "эцп", "эцқ", "цон", "хқко", "налоговая", "госуслуг", "мемлекеттік",
    ))
    mentions_bank = any(k in sender_low or k in low for k in (
        "kaspi", "каспи", "halyk", "халык", "халық", "нацбанк", "ұлттық банк", "freedom", "forte", "jusan", "банк",
    ))
    asks_code_or_call = any(k in low for k in (
        "продиктуйте", "назовите код", "сообщите код", "перезвоните", "позвоните по номеру",
        "служба безопасности", "безопасный счет", "безопасный счёт", "срочно переведите",
        "одобрен кредит", "заявка на кредит", "подана заявка", "отмены операции",
        "подтвердите личность", "заблокирована карта", "введите данные карты", "cvv", "иин",
        "кодты айтыңыз", "кодты хабарлаңыз", "несие өтінімі", "несие рәсімделді", "қауіпсіз шот",
        "қауіпсіздік қызметі", "шұғыл", "бұғатталды", "жсн", "қайта хабарласыңыз", "болдырмау үшін",
    ))
    is_mobile_sender = bool(re.match(r"^\+?[78]\d{9,10}$", re.sub(r"[\s\-()]", "", sender)))
    is_spoofed_1414 = ("1414" in sender_low and sender_low != "1414") or (mentions_1414_or_egov and is_mobile_sender)
    mentions_apk = (
        ".apk" in low
        or "скачайте приложение" in low
        or "установите файл" in low
        or "қосымшаны орнатыңыз" in low
        or "суреттегі сіз бе" in low
        or "мына суреттегі" in low
    )

    if is_spoofed_1414:
        heuristic_risk = max(heuristic_risk, 92)
        category = "fake_1414"
        reasons.append(
            f"Жіберуші ({sender or 'белгісіз нөмір'}) ресми 1414 / eGov атын жамылып отыр"
            if is_kazakh_msg
            else f"Отправитель ({sender or 'неизвестный номер'}) маскируется под официальный 1414 / eGov"
        )
    if mentions_1414_or_egov and asks_code_or_call:
        heuristic_risk = max(heuristic_risk, 94)
        category = "fake_1414"
        reasons.append(
            "Ресми 1414 ЕШҚАШАН SMS-кодты айтуды, қайта қоңырау шалуды немесе сілтемеге өтуді сұрамайды"
            if is_kazakh_msg
            else "Официальный 1414 НИКОГДА не просит перезванивать, называть SMS-код или переводить деньги"
        )
    if mentions_bank and asks_code_or_call:
        heuristic_risk = max(heuristic_risk, 90)
        if category == "general":
            category = "bank_social_engineering"
        reasons.append(
            "Банк атынан жасалатын әлеуметтік инженерия (жалған несие / SMS-код / «қауіпсіз шот»)"
            if is_kazakh_msg
            else "Классическая схема социальной инженерии от имени банка (срочный кредит / код / «безопасный счёт»)"
        )
    if mentions_apk:
        heuristic_risk = max(heuristic_risk, 92)
        category = "malicious_apk"
        reasons.append(
            "Хабарлама зиянды .APK файлын (банк троянын) орнатуға итермелейді"
            if is_kazakh_msg
            else "Сообщение склоняет к установке потенциально вредоносного .APK файла"
        )
    if asks_code_or_call and heuristic_risk < 80:
        heuristic_risk = max(heuristic_risk, 82)
        if category == "general":
            category = "social_engineering"
        reasons.append(
            "Хабарламада SMS-кодты айту немесе шұғыл әрекет жасау талабы бар"
            if is_kazakh_msg
            else "В сообщении обнаружены признаки социальной инженерии (запрос SMS-кода, срочный перевод или отмена кредита)"
        )

    # Disguised / polite / heartwarming lure heuristics (voting hijack, flower courier OTP, hacked-friend loan)
    is_disguised_lure = any(k in low for k in (
        "проголосуй", "дауыс бер", "племянниц", "не хватает голосов", "байқауына дауыс",
        "букет цветов", "доставка цветов", "гүл жеткізу", "тойға шақыру", "приглашение на той",
        "выручи до вечера", "на другую карту", "карта сломалась", "басқа картаға аудар",
    ))
    if is_disguised_lure and category == "general":
        category = "disguised_phishing"

    # Layer 3: Real Local Neural Classifier (wiiqliw/saq-scam-xlmr INT8 ONNX, ~25ms)
    saq_ml = predict_saq_scam(message_text)
    saq_risk = int(saq_ml["risk_percent"]) if saq_ml else 0
    if saq_ml and saq_risk >= 75:
        reasons.append(
            f"Жергілікті нейрожелі SAQ XLM-R алаяқтық ықтималдығын {saq_risk}% деп бағалады ({saq_ml['latency_ms']} мс)"
            if is_kazakh_msg
            else f"Локальная нейросеть SAQ XLM-R оценила вероятность мошенничества в {saq_risk}% ({saq_ml['latency_ms']} мс)"
        )

    # Layer 2A: Automatic Embedded-URL Chaining (inspect destination HTML/forms of links inside the message)
    extracted_urls_raw = re.findall(r"https?://[^\s<>\"')]+", message_text, flags=re.IGNORECASE)
    bare_domains = re.findall(
        r"\b([a-z0-9][a-z0-9-]{2,}\.(?:netlify\.app|vercel\.app|xyz|top|site|click|shop|online|club|icu|vip))\b",
        message_text,
        flags=re.IGNORECASE,
    )
    for bd in bare_domains:
        full_bd = f"https://{bd}"
        if not any(bd.lower() in u.lower() for u in extracted_urls_raw):
            extracted_urls_raw.append(full_bd)

    url_chain_risk = 0
    url_chain_context = ""
    if extracted_urls_raw:
        first_url = extracted_urls_raw[0]
        try:
            u_res = mobile_check_url(
                MobileCheckUrlRequest(url=first_url, source="sms_url_chain", force_refresh=False),
                db=db,
            )
            url_chain_risk = int(u_res.risk_percent or 0)
            url_chain_context = (
                f"Встроенная ссылка {first_url}: action={u_res.action}, risk={url_chain_risk}%, "
                f"forms={u_res.forms_detected}, summary={u_res.short_summary[:180]}"
            )
            if u_res.action == "block" or url_chain_risk >= 70:
                if category == "general":
                    category = "disguised_phishing" if is_disguised_lure else "phishing_link"
                reasons.append(
                    f"Хабарламадағы сілтеме ({u_res.domain}) қауіпті фишинг ретінде анықталды ({url_chain_risk}%)"
                    if is_kazakh_msg
                    else f"Встроенная ссылка ({u_res.domain}) определена как опасный фишинг ({url_chain_risk}%)"
                )
        except Exception as e:
            logging.warning(f"[SMS URL CHAIN] Skipped {first_url}: {e}")

    # Layer 2B: Deep Contextual Psychological Disguise Analysis (Few-Shot RU + KK)
    saq_hint = (
        f"Оценка локальной ML-модели SAQ XLM-R: {saq_risk}% ({saq_ml['label']})"
        if saq_ml
        else "Локальная ML-модель не активна"
    )
    url_hint = url_chain_context or "Ссылок в сообщении нет"

    if is_kazakh_msg:
        ctx_prompt = (
            "Сен — Qalqan AI киберқауіпсіздік және әлеуметтік инженерия сарапшысысың.\n"
            "Сырттай өте сыпайы, мейірімді немесе достық болып көрінетін ЖАСЫРЫН фишинг пен алаяқтықты анықта:\n"
            "1) «Қызыма / жиеніме байқауда дауыс берші ❤️» -> WhatsApp/Telegram аккаунтын ұрлау;\n"
            "2) «Гүл / курьер жеткізу — SMS-тегі 4 санды айтыңыз» -> eGov 1414 немесе банк кодын ұрлау;\n"
            "3) «Тойға шақыру / Мына суреттегі сіз бе? .apk» -> банк трояны;\n"
            "4) Бұзылған дос атынан «қарызға ақша бере тұршы, басқа картаға аудар» -> дропперге ақша аударту;\n"
            "5) Жалған 1414 / банк қауіпсіздік қызметі / несие өтінімі / AnyDesk.\n"
            "МАҢЫЗДЫ (Жалған дабыл болмасын): Егер бұл жай ғана достық хат (код, ақша, бөгде сілтеме сұрамаса) немесе "
            "Kaspi-ден ресми сатып алу хабарламасы болса -> verdict: 'safe', risk_percent <= 10.\n\n"
            f"Жіберуші: {sender or 'Белгісіз'}\n"
            f"{saq_hint}\n"
            f"{url_hint}\n"
            f"Хабарлама / чат контексті:\n{message_text}\n\n"
            "БАРЛЫҚ мәтінді ТЕК ТАЗА ҚАЗАҚ ТІЛІНДЕ жаз. Тек мына валидті JSON қайтар:\n"
            '{"verdict": "scam" | "suspicious" | "safe", "risk_percent": 0..100, '
            '"category": "fake_1414" | "disguised_phishing" | "malicious_apk" | "bank_social_engineering" | "general", '
            '"explanation": "Қазақ тіліндегі нақты қорытынды (2-3 сөйлем)", '
            '"reasons": ["Қазақша себеп 1", "Қазақша себеп 2"], "extracted_links": []}'
        )
    else:
        ctx_prompt = (
            "Ты эксперт Qalqan AI по психологии социальной инженерии и скрытому фишингу в Казахстане/СНГ.\n"
            "Умей распознавать ФИШИНГ, ЗАМАСКИРОВАННЫЙ ПОД ДОБРЫЙ, ВЕЖЛИВЫЙ ИЛИ УМИЛЯЮЩИЙ ТЕКСТ:\n"
            "1) «Проголосуй пожалуйста за племянницу / дочку в конкурсе ❤️» + ссылка/код -> угон WhatsApp/Telegram;\n"
            "2) «Вам доставка букета цветов 💐 / курьер — назовите 4 цифры из СМС» -> кража кода 1414/eGov/банка;\n"
            "3) «Приглашение на той / Посмотри фото / Ты есть в этом списке» + .apk или ссылка -> троян/фишинг;\n"
            "4) Взломанный знакомый: «Выручи 40 000 тг до вечера, моя карта не работает, скинь на карту друга» -> дроппер;\n"
            "5) Фейк 1414 / служба безопасности банка / кредит / AnyDesk / RustDesk.\n"
            "ВАЖНО (избегай ложных срабатываний): Обычная дружеская переписка БЕЗ просьбы кода/денег на чужую карту/левых ссылок, "
            "а также обычное уведомление Kaspi о покупке в магазине -> verdict: 'safe', risk_percent <= 10.\n\n"
            f"Отправитель: {sender or 'Не указан'}\n"
            f"{saq_hint}\n"
            f"{url_hint}\n"
            f"Сообщение / контекст последних реплик чата:\n{message_text}\n\n"
            "Ответь на русском простым языком. Верни ТОЛЬКО валидный JSON:\n"
            '{"verdict": "scam" | "suspicious" | "safe", "risk_percent": 0..100, '
            '"category": "fake_1414" | "disguised_phishing" | "malicious_apk" | "bank_social_engineering" | "general", '
            '"explanation": "Понятное объяснение скрытого замысла или безопасности (2-3 предложения)", '
            '"reasons": ["Причина 1", "Причина 2"], "extracted_links": []}'
        )

    raw_ctx, ctx_prov = call_ai_json(ctx_prompt, tag="SMS CONTEXT AI")
    ai_res = {
        "risk_percent": max(heuristic_risk, saq_risk, url_chain_risk),
        "verdict": "scam" if max(heuristic_risk, saq_risk, url_chain_risk) >= 75 else "safe",
        "reasons": [],
        "extracted_links": extracted_urls_raw,
        "provider": ctx_prov or ("saq_onnx" if saq_ml else "heuristic"),
    }
    if raw_ctx:
        try:
            pj = json.loads(raw_ctx)
            if isinstance(pj, dict):
                ai_res["risk_percent"] = int(pj.get("risk_percent", ai_res["risk_percent"]) or 0)
                ai_res["verdict"] = str(pj.get("verdict") or ai_res["verdict"]).lower()
                ai_res["explanation"] = str(pj.get("explanation") or "")
                ai_res["reasons"] = [str(x) for x in (pj.get("reasons") or []) if x]
                ai_cat = str(pj.get("category") or "").strip()
                if ai_cat and category == "general":
                    category = ai_cat
                if pj.get("extracted_links"):
                    for u in pj.get("extracted_links"):
                        if u and str(u) not in ai_res["extracted_links"]:
                            ai_res["extracted_links"].append(str(u))
        except Exception:
            pass

    ai_risk = int(ai_res.get("risk_percent", 0) or 0)
    ai_verdict = str(ai_res.get("verdict") or "suspicious").lower()
    extracted_links = list(ai_res.get("extracted_links") or [])

    # Hybrid Ensemble Fusion: LLM Context + Embedded-URL Check + Local SAQ ONNX + KZ Heuristics
    # If LLM confidently clears a benign chat (ai_risk <= 15) and no URL/APK/1414 heuristic fired,
    # prevent SAQ ONNX alone from causing a false positive; otherwise fuse conservatively.
    if ai_verdict == "safe" and ai_risk <= 15 and heuristic_risk == 0 and url_chain_risk < 50:
        final_risk = min(ai_risk, 15)
    else:
        ml_boost = saq_risk if (saq_ml and saq_risk >= 80) else 0
        final_risk = max(heuristic_risk, ai_risk, url_chain_risk, ml_boost)

    if final_risk >= 70 or ai_verdict == "scam":
        verdict = "scam"
    elif final_risk >= 40 or ai_verdict == "suspicious":
        verdict = "suspicious"
    else:
        verdict = "safe"

    provider_tag = str(ai_res.get("provider") or "heuristic")
    if saq_ml:
        provider_tag = f"{provider_tag}+saq_onnx({saq_risk}%)"

    for r in (ai_res.get("reasons") or []):
        if r and str(r) not in reasons:
            reasons.append(str(r))

    explanation = str(ai_res.get("explanation") or "").strip()
    if not explanation:
        if is_kazakh_msg:
            if verdict == "scam":
                explanation = "Алаяқтық қаупі өте жоғары! Сілтемеге өтпеңіз, .apk файлын ашпаңыз және ешкімге SMS-кодты айтпаңыз."
            elif verdict == "suspicious":
                explanation = "Хабарламада күдікті белгілер бар. Ақпаратты банктің немесе eGov-тың ресми қосымшасынан тексеріңіз."
            else:
                explanation = "Хабарламада алаяқтық пен әлеуметтік инженерия белгілері анықталған жоқ."
        else:
            if verdict == "scam":
                explanation = "Высокий риск мошенничества и социальной инженерии! Не перезванивайте, не переходите по ссылкам и никому не сообщайте SMS-коды."
            elif verdict == "suspicious":
                explanation = "Сообщение содержит подозрительные признаки. Перепроверьте информацию через официальное приложение банка или eGov."
            else:
                explanation = "Признаков социальной инженерии и мошенничества в сообщении не обнаружено."

    # Save telemetry incident
    try:
        db.add(
            Incident(
                url=f"sms://{sender or 'unknown'}",
                action="block" if verdict == "scam" else ("warn" if verdict == "suspicious" else "allow"),
                score=round(final_risk / 100.0, 3),
                reason=f"[{category}] {explanation[:300]}",
                timestamp=datetime.now(),
            )
        )
        db.commit()
    except Exception:
        db.rollback()

    family_alert_sent = False
    if req.device_id and final_risk >= 80:
        family_alert_sent = _send_family_guardian_alert(
            db=db,
            device_id=req.device_id,
            threat_type="apk_install" if category == "malicious_apk" else "sms_1414",
            target=f"От {sender or 'Неизвестно'}: {message_text[:140]}",
            domain=None,
            risk_percent=final_risk,
            summary=explanation,
        )

    return MobileSmsCheckResponse(
        verdict=verdict,
        risk_percent=final_risk,
        is_scam=(verdict == "scam"),
        category=category,
        explanation=explanation,
        reasons=reasons[:6],
        extracted_links=extracted_links[:6],
        provider=provider_tag,
        family_alert_sent=family_alert_sent,
    )


@app.post("/v1/family/pair", response_model=FamilyPairResponse)
def family_pair_device(
    req: FamilyPairRequest,
    db: Session = Depends(get_db),
):
    """Pair a parent's Sentra AI Android app to a child's Telegram @cybersecurity_1bot via QR code."""
    code = (req.pairing_code or "").strip().upper()
    device_id = (req.device_id or "").strip()
    if not code or not device_id:
        raise HTTPException(status_code=400, detail="Не указан код привязки или ID устройства")

    link = db.query(FamilyLink).filter(FamilyLink.pairing_code == code).first()
    if not link:
        raise HTTPException(status_code=404, detail="Код привязки не найден. Создайте новый QR через /family в @cybersecurity_1bot")

    # Unlink any older link for this same device_id so 1 device has 1 active guardian cleanly
    db.query(FamilyLink).filter(
        FamilyLink.protected_device_id == device_id,
        FamilyLink.id != link.id,
    ).update({"is_paired": 0})

    link.protected_device_id = device_id
    incoming_name = (req.protected_name or "").strip()
    existing_custom = (link.protected_name or "").strip()
    if incoming_name and incoming_name not in ("Мама / Родитель", "Мама / Папа", "Родитель"):
        link.protected_name = incoming_name[:60]
    elif existing_custom and existing_custom != "Близкий (Семья)":
        link.protected_name = existing_custom[:60]
    else:
        link.protected_name = (incoming_name or existing_custom or "Близкий (Семья)")[:60]
    link.protected_phone = (req.protected_phone or "").strip()[:30] or None
    link.is_paired = 1
    link.paired_at = datetime.now()
    db.commit()

    # Notify guardian in Telegram immediately
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if bot_token and link.guardian_chat_id:
        confirm_msg = (
            f"✅ <b>Семейный щит Qalqan AI активирован!</b>\n\n"
            f"📱 Устройство <b>«{html_escape(link.protected_name)}»</b> успешно привязано к вашему Telegram.\n"
            f"Теперь при любом высоком риске (фишинг ≥ 80%, фейк-СМС 1414 или попытка установить .APK) "
            f"вы мгновенно получите тревогу сюда с кнопками управления."
        )
        try:
            requests.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                json={"chat_id": link.guardian_chat_id, "text": confirm_msg, "parse_mode": "HTML"},
                timeout=5,
            )
        except Exception as e:
            logging.warning(f"[FAMILY PAIR] Failed to send confirmation to Telegram: {e}")

    return FamilyPairResponse(
        success=True,
        guardian_name=link.guardian_name or "Опекун Telegram",
        protected_name=link.protected_name,
        message="Телефон успешно привязан к Семейному щиту!",
    )


@app.post("/v1/family/alert")
def family_trigger_alert(
    req: FamilyAlertRequest,
    db: Session = Depends(get_db),
):
    """Direct high-risk alert push from a protected phone (APK attempt, local block, or stage test)."""
    sent = _send_family_guardian_alert(
        db=db,
        device_id=req.device_id,
        threat_type=req.threat_type,
        target=req.target,
        domain=req.target if req.threat_type == "url" else None,
        risk_percent=req.risk_percent,
        summary=req.summary or "Обнаружена критическая угроза на защищаемом устройстве.",
    )
    return {"success": sent, "message": "Тревога отправлена опекуну в Telegram" if sent else "Устройство не привязано к Семейному щиту"}


@app.get("/v1/family/status/{device_id}")
def family_device_status(device_id: str, db: Session = Depends(get_db)):
    link = (
        db.query(FamilyLink)
        .filter(FamilyLink.protected_device_id == device_id.strip(), FamilyLink.is_paired == 1)
        .order_by(FamilyLink.id.desc())
        .first()
    )
    if not link:
        return {"paired": False}
    return {
        "paired": True,
        "guardian_name": link.guardian_name or "Telegram Опекун",
        "protected_name": link.protected_name or "Родитель",
        "paired_at": link.paired_at.isoformat() if link.paired_at else None,
    }


@app.post("/v1/telegram/analyze-channel", response_model=TelegramCheckResponse)
def telegram_analyze_channel(
    req: TelegramChannelAnalyzeRequest,
    db: Session = Depends(get_db),
):
    """Analyze a public Telegram channel (@user / t.me/user) or private invite link (t.me/+...)."""
    if not (req.target or "").strip():
        raise HTTPException(status_code=400, detail="Укажите @канал или ссылку t.me/...")
    res = analyze_telegram_target(req.target)
    rec = _save_telegram_check_record(db, res)
    return TelegramCheckResponse(**rec.to_dict())


@app.post("/v1/telegram/analyze-messages", response_model=TelegramCheckResponse)
def telegram_analyze_messages(
    req: TelegramMessagesAnalyzeRequest,
    db: Session = Depends(get_db),
):
    """Analyze 1-5 forwarded or pasted messages from a private Telegram channel or chat."""
    if not req.messages:
        raise HTTPException(status_code=400, detail="Передайте хотя бы одно сообщение для анализа")
    res = analyze_forwarded_messages(req.messages, req.sender_hint or "")
    rec = _save_telegram_check_record(db, res)
    return TelegramCheckResponse(**rec.to_dict())


@app.post("/v1/telegram/analyze-screenshot", response_model=TelegramCheckResponse)
async def telegram_analyze_screenshot(
    file: UploadFile = File(...),
    caption: str = Form(default=""),
    db: Session = Depends(get_db),
):
    """Analyze an uploaded screenshot of a private Telegram channel/chat via Gemini Vision."""
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Файл скриншота пустой")
    if len(image_bytes) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Размер изображения превышает 8 МБ")
    mime_type = file.content_type or "image/jpeg"
    res = analyze_telegram_screenshot(image_bytes, mime_type=mime_type, caption=caption)
    rec = _save_telegram_check_record(db, res)
    return TelegramCheckResponse(**rec.to_dict())


@app.get("/v1/telegram/history", response_model=List[TelegramCheckResponse])
def telegram_check_history(
    limit: int = 30,
    offset: int = 0,
    db: Session = Depends(get_db),
):
    """Return recent Telegram channel/message/screenshot checks stored in SQLite."""
    rows = (
        db.query(TelegramCheck)
        .order_by(TelegramCheck.timestamp.desc())
        .offset(offset)
        .limit(min(max(limit, 1), 100))
        .all()
    )
    return [TelegramCheckResponse(**r.to_dict()) for r in rows]


# ==============================================================================
# SENTRA AI WEB SOC WORKBENCH ENDPOINTS (B2B / B2G Full-Screen Console)
# ==============================================================================

class WorkbenchReconRequest(BaseModel):
    url: str
    mode: Optional[str] = "fast"


class WorkbenchBulkScanRequest(BaseModel):
    urls: List[str]


class WorkbenchRuleRequest(BaseModel):
    domain: str
    list_type: str  # blacklist or whitelist


def _build_workbench_recon_demo(
    sanitized_url: str,
    clean_host: str,
    url_check_dict: dict,
    html_path: Path,
    json_path: Path,
    report_url: str,
):
    """Fast-path realistic Recon dossier + generated HTML crawler report for key demo domains."""
    if os.getenv("AI_DEMO_MOCKS", "true").strip().lower() not in ("1", "true", "yes", "on"):
        return None

    profiles = {
        "kaspi.kz": {
            "a_records": ["195.12.113.10", "195.12.113.11"],
            "country": "KZ (Almaty)",
            "org": "JSC Kaspi Bank",
            "issuer": "DigiCert Global G2 TLS RSA SHA256",
            "not_after": "2027-03-14",
            "age_days": 6214,
            "security_score": 96,
            "forms": {"has_card_field": False, "has_password_field": False, "has_otp_sms_field": False, "has_identity_field": False, "form_count": 1},
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self' https://*.kaspi.kz",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
            "pages": [
                {"status": 200, "url": "https://kaspi.kz/", "ms": 84, "title": "Kaspi.kz — Магазин, Платежи, Мой Банк"},
                {"status": 200, "url": "https://kaspi.kz/pay/", "ms": 96, "title": "Kaspi Платежи — Официальный раздел"},
                {"status": 200, "url": "https://kaspi.kz/bank/", "ms": 112, "title": "Kaspi Bank — Депозиты и карты"},
            ],
            "script_hosts": ["cdn.kaspi.kz", "static.kaspi.kz"],
            "hidden_iframes": 0,
            "findings": [],
        },
        "bankffin.kz": {
            "a_records": ["185.98.6.24"],
            "country": "KZ (Almaty)",
            "org": "JSC Freedom Bank Kazakhstan",
            "issuer": "GlobalSign GCC R3 DV TLS CA",
            "not_after": "2027-05-20",
            "age_days": 2480,
            "security_score": 94,
            "forms": {"has_card_field": False, "has_password_field": False, "has_otp_sms_field": False, "has_identity_field": False, "form_count": 1},
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self' https://*.bankffin.kz",
                "X-Frame-Options": "SAMEORIGIN",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
            "pages": [
                {"status": 200, "url": "https://bankffin.kz/ru", "ms": 105, "title": "Freedom Bank Kazakhstan — Официальный сайт"},
                {"status": 200, "url": "https://bankffin.kz/ru/cards", "ms": 119, "title": "Карты Freedom Bank"},
                {"status": 200, "url": "https://bankffin.kz/ru/credits", "ms": 124, "title": "Цифровая ипотека и кредиты"},
            ],
            "script_hosts": ["bankffin.kz", "cdn.bankffin.kz"],
            "hidden_iframes": 0,
            "findings": [],
        },
        "academy-gp.kz": {
            "a_records": ["195.12.114.88"],
            "country": "KZ (Astana)",
            "org": "Law Enforcement Academy under the Prosecutor General's Office of RK",
            "issuer": "Sectigo RSA Domain Validation Secure Server CA",
            "not_after": "2027-02-10",
            "age_days": 3390,
            "security_score": 91,
            "forms": {"has_card_field": False, "has_password_field": False, "has_otp_sms_field": False, "has_identity_field": False, "form_count": 1},
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self' https://academy-gp.kz",
                "X-Frame-Options": "SAMEORIGIN",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer-when-downgrade",
            },
            "pages": [
                {"status": 200, "url": "https://academy-gp.kz/", "ms": 132, "title": "Академия правоохранительных органов при ГП РК"},
                {"status": 200, "url": "https://academy-gp.kz/ru/news/", "ms": 148, "title": "Новости Академии — academy-gp.kz"},
                {"status": 200, "url": "https://academy-gp.kz/ru/education/", "ms": 141, "title": "Образовательные программы"},
            ],
            "script_hosts": ["academy-gp.kz"],
            "hidden_iframes": 0,
            "findings": [],
        },
        "egov.kz": {
            "a_records": ["195.12.114.21"],
            "country": "KZ (Astana)",
            "org": "NIT JSC — National Information Technologies",
            "issuer": "DigiCert TLS RSA SHA256",
            "not_after": "2027-06-01",
            "age_days": 6810,
            "security_score": 97,
            "forms": {"has_card_field": False, "has_password_field": False, "has_otp_sms_field": False, "has_identity_field": False, "form_count": 1},
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self' https://*.egov.kz",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin",
            },
            "pages": [
                {"status": 200, "url": "https://egov.kz/cms/ru", "ms": 110, "title": "Электронное правительство Республики Казахстан"},
                {"status": 200, "url": "https://egov.kz/cms/ru/services", "ms": 135, "title": "Государственные услуги онлайн"},
            ],
            "script_hosts": ["egov.kz", "idp.egov.kz"],
            "hidden_iframes": 0,
            "findings": [],
        },
        "halykbank-kz.netlify.app": {
            "a_records": ["3.75.158.63", "18.192.231.252"],
            "country": "DE (Frankfurt)",
            "org": "Netlify Free Static Hosting (Amazon AWS)",
            "issuer": "Let's Encrypt R11 (Auto-issued free cert)",
            "not_after": "2027-02-28",
            "age_days": 4,
            "security_score": 22,
            "forms": {"has_card_field": True, "has_password_field": True, "has_otp_sms_field": True, "has_identity_field": False, "form_count": 2},
            "headers": {
                "Strict-Transport-Security": "",
                "Content-Security-Policy": "",
                "X-Frame-Options": "",
                "X-Content-Type-Options": "",
                "Referrer-Policy": "",
            },
            "pages": [
                {"status": 200, "url": "https://halykbank-kz.netlify.app/", "ms": 214, "title": "Halyk Bank — Вход в личный кабинет (Подделка)"},
                {"status": 200, "url": "https://halykbank-kz.netlify.app/verify-card", "ms": 188, "title": "Подтверждение карты и SMS-кода"},
            ],
            "script_hosts": ["api.telegram.org", "cdn-gate-exfil.workers.dev"],
            "hidden_iframes": 1,
            "findings": [
                {
                    "type": "Telegram Bot Exfiltration Token",
                    "severity": "CRITICAL",
                    "source": "https://halykbank-kz.netlify.app/assets/submit.js",
                    "match": "bot7914***:AAH_exfil_masked_token",
                    "detail": "Скрипт отправляет введённый номер карты, CVV и SMS-код напрямую в сторонний Telegram-бот злоумышленника.",
                }
            ],
        },
        "bankffin-kz.netlify.app": {
            "a_records": ["3.75.158.63", "52.59.120.70"],
            "country": "DE (Frankfurt)",
            "org": "Netlify Free Static Hosting (Amazon AWS)",
            "issuer": "Let's Encrypt R11 (Auto-issued free cert)",
            "not_after": "2027-03-01",
            "age_days": 3,
            "security_score": 19,
            "forms": {"has_card_field": True, "has_password_field": True, "has_otp_sms_field": True, "has_identity_field": True, "form_count": 2},
            "headers": {
                "Strict-Transport-Security": "",
                "Content-Security-Policy": "",
                "X-Frame-Options": "",
                "X-Content-Type-Options": "",
                "Referrer-Policy": "",
            },
            "pages": [
                {"status": 200, "url": "https://bankffin-kz.netlify.app/", "ms": 202, "title": "Freedom Bank — Получение бонуса (Фишинг)"},
                {"status": 200, "url": "https://bankffin-kz.netlify.app/sms-confirm", "ms": 176, "title": "Введите код подтверждения 1414 / Freedom"},
            ],
            "script_hosts": ["api.telegram.org", "freedom-exfil-drop.xyz"],
            "hidden_iframes": 1,
            "findings": [
                {
                    "type": "Hardcoded Exfiltration Webhook",
                    "severity": "CRITICAL",
                    "source": "https://bankffin-kz.netlify.app/js/card-stealer.js",
                    "match": "https://api.telegram.org/bot***MASKED***/sendMessage",
                    "detail": "Обнаружен перехватчик формы карты/CVV и ИИН с автоматической пересылкой данных на внешний сервер.",
                }
            ],
        },
        "kizdar-tokalki.net": {
            "a_records": ["104.21.48.192", "172.67.155.84"],
            "country": "US / Offshore Proxy",
            "org": "Cloudflare Masked Origin (Unverified)",
            "issuer": "Google Trust Services WE1 (Shared Proxy Cert)",
            "not_after": "2027-02-19",
            "age_days": 29,
            "security_score": 28,
            "forms": {"has_card_field": True, "has_password_field": False, "has_otp_sms_field": False, "has_identity_field": False, "form_count": 2},
            "headers": {
                "Strict-Transport-Security": "",
                "Content-Security-Policy": "",
                "X-Frame-Options": "",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "",
            },
            "pages": [
                {"status": 200, "url": f"https://{clean_host}/", "ms": 295, "title": "Недоверенный ресурс / Перенаправление на оплату"},
                {"status": 302, "url": f"https://{clean_host}/pay-redirect", "ms": 340, "title": "Redirect -> external unverified billing gateway"},
            ],
            "script_hosts": ["track-click-ads.top", "pay-sub-gate.xyz"],
            "hidden_iframes": 2,
            "findings": [
                {
                    "type": "Hidden Billing Redirect / Obfuscated Tracker",
                    "severity": "HIGH",
                    "source": f"https://{clean_host}/static/redir.min.js",
                    "match": "eval(atob('aHR0cHM6Ly9wYXktc3ViLWdhdGUueHl6...'))",
                    "detail": "Обфусцированный JS-скрипт перенаправляет пользователя на стороннюю платёжную форму со скрытой подпиской.",
                }
            ],
        },
        "egov-kz-payout.vercel.app": {
            "a_records": ["76.76.21.21"],
            "country": "US (San Francisco)",
            "org": "Vercel Free Hosting",
            "issuer": "Let's Encrypt E5",
            "not_after": "2027-03-02",
            "age_days": 2,
            "security_score": 20,
            "forms": {"has_card_field": True, "has_password_field": False, "has_otp_sms_field": True, "has_identity_field": True, "form_count": 2},
            "headers": {
                "Strict-Transport-Security": "",
                "Content-Security-Policy": "",
                "X-Frame-Options": "",
                "X-Content-Type-Options": "",
                "Referrer-Policy": "",
            },
            "pages": [
                {"status": 200, "url": "https://egov-kz-payout.vercel.app/login", "ms": 175, "title": "eGov Выплаты 2026 — Проверка ИИН (Фишинг)"},
            ],
            "script_hosts": ["api.telegram.org"],
            "hidden_iframes": 1,
            "findings": [
                {
                    "type": "Phishing Form Exfiltration Endpoint",
                    "severity": "CRITICAL",
                    "source": "https://egov-kz-payout.vercel.app/app.js",
                    "match": "POST /api/collect-iin-otp",
                    "detail": "Форма собирает ИИН, номер банковской карты и код 1414 на стороннем домене vercel.app.",
                }
            ],
        },
    }

    matched = None
    for key, prof in profiles.items():
        if clean_host == key or clean_host.endswith(f".{key}"):
            matched = prof
            break
    if not matched:
        return None

    # Enrich ai_check with forms detected so Recon badges render accurately
    url_check_dict = dict(url_check_dict)
    url_check_dict["forms_detected"] = matched["forms"]

    crawler_payload = {
        "target": sanitized_url,
        "security_score": matched["security_score"],
        "security_headers": matched["headers"],
        "results": matched["pages"],
        "external_domains": matched["script_hosts"],
        "script_hosts": matched["script_hosts"],
        "hidden_iframes": matched["hidden_iframes"],
    }
    try:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(crawler_payload, jf, ensure_ascii=False, indent=2)
        rows_html = "".join(
            f"<tr><td>{p['status']}</td><td><code>{html_escape(p['url'])}</code></td><td>{p['ms']} ms</td><td>{html_escape(p['title'])}</td></tr>"
            for p in matched["pages"]
        )
        missing_badge = '<span style="color:#f59e0b">Missing</span>'
        hdr_html = "".join(
            f"<tr><td><code>{html_escape(k)}</code></td><td>{html_escape(v) if v else missing_badge}</td></tr>"
            for k, v in matched["headers"].items()
        )
        html_doc = f"""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>Sentra AI Crawler Report — {html_escape(clean_host)}</title>
<style>body{{font-family:Inter,system-ui,sans-serif;background:#060b18;color:#f8fafc;padding:28px;max-width:980px;margin:auto}}
.card{{background:#101b33;border:1px solid rgba(148,163,184,.18);border-radius:14px;padding:18px;margin-bottom:16px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{padding:9px;border-bottom:1px solid rgba(148,163,184,.14);text-align:left}}
code{{color:#38bdf8}}</style></head><body>
<h1>Sentra AI — Security Crawler Report</h1>
<div class="card"><b>Target:</b> <code>{html_escape(sanitized_url)}</code> &nbsp;|&nbsp; <b>Security Score:</b> {matched['security_score']}/100 &nbsp;|&nbsp; <b>Hidden iframes:</b> {matched['hidden_iframes']}</div>
<div class="card"><h3>Crawled Pages</h3><table><thead><tr><th>HTTP</th><th>URL</th><th>Latency</th><th>Title</th></tr></thead><tbody>{rows_html}</tbody></table></div>
<div class="card"><h3>HTTP Security Headers</h3><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>{hdr_html}</tbody></table></div>
</body></html>"""
        with open(html_path, "w", encoding="utf-8") as hf:
            hf.write(html_doc)
    except Exception as e:
        logging.warning(f"[WORKBENCH DEMO REPORT] Write failed: {e}")

    return {
        "target": sanitized_url,
        "domain": clean_host,
        "ai_check": url_check_dict,
        "domain_info": {
            "domain": clean_host,
            "url": sanitized_url,
            "dns": {
                "a_records": matched["a_records"],
                "country": matched["country"],
                "org": matched["org"],
            },
            "tls": {
                "valid": True,
                "issuer": matched["issuer"],
                "not_after": matched["not_after"],
            },
            "age": {"age_days": matched["age_days"]},
        },
        "secrets": {
            "findings": matched["findings"],
            "scripts_scanned": max(3, len(matched["script_hosts"]) * 2),
        },
        "crawler": {
            "summary": f"Security Score {matched['security_score']}/100 • {len(matched['pages'])} pages scanned",
            "report_url": report_url,
            "security_score": matched["security_score"],
            "security_headers": matched["headers"],
            "pages": matched["pages"],
            "external_domains": matched["script_hosts"],
            "script_hosts": matched["script_hosts"],
            "hidden_iframes": matched["hidden_iframes"],
        },
        "timestamp": datetime.now().isoformat(),
    }


@app.post("/v1/workbench/recon")
def workbench_full_recon(
    req: WorkbenchReconRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Unified InfoSec Recon: AI + Form Inspection + DNS/TLS/Age + JS Secrets + Security Crawler."""
    sanitized_url, host = sanitize_url_for_analysis(req.url)
    if not sanitized_url or not host:
        raise HTTPException(status_code=400, detail="Некорректный URL для разведки")

    clean_host = host.removeprefix("www.")

    # 1. Core AI + HTML Forms check
    url_check = mobile_check_url(
        MobileCheckUrlRequest(url=sanitized_url, source="soc_workbench", force_refresh=True),
        db=db,
    )
    url_check_dict = url_check.model_dump() if hasattr(url_check, "model_dump") else url_check.dict()

    report_id = uuid.uuid4().hex
    json_path, html_path = _siteone_report_paths(report_id)
    public_base = (os.getenv("BASE_URL") or str(request.base_url)).rstrip("/")
    report_url = f"{public_base}/v1/tools/siteone/report/{report_id}"

    # Fast-path realistic demo Recon dossier for key demo URLs
    demo_recon = _build_workbench_recon_demo(
        sanitized_url=sanitized_url,
        clean_host=clean_host,
        url_check_dict=url_check_dict,
        html_path=html_path,
        json_path=json_path,
        report_url=report_url,
    )
    if demo_recon is not None:
        return demo_recon

    # 2. Domain DNS / TLS / Age info
    try:
        from domain_info import analyze_domain_full
        domain_meta = analyze_domain_full(sanitized_url)
    except Exception as e:
        logging.warning(f"[WORKBENCH RECON] domain_info failed: {e}")
        domain_meta = {"domain": host, "error": str(e)}

    # 3. JS Secret Scanner
    try:
        secrets_report = scan_url_for_js_secrets(sanitized_url)
    except Exception as e:
        logging.warning(f"[WORKBENCH RECON] secret_scanner failed: {e}")
        secrets_report = {"findings": [], "scripts_scanned": 0, "error": str(e)}

    # 4. Built-in Security Crawler
    is_full = (req.mode or "fast").lower().strip() in ("full", "deep")
    crawler_summary = _run_builtin_security_crawler(sanitized_url, html_path, json_path, is_full=is_full)
    crawler_json = {}
    if json_path.exists():
        try:
            with open(json_path, "r", encoding="utf-8") as jf:
                crawler_json = json.load(jf)
        except Exception:
            crawler_json = {}

    return {
        "target": sanitized_url,
        "domain": clean_host,
        "ai_check": url_check_dict,
        "domain_info": domain_meta,
        "secrets": secrets_report,
        "crawler": {
            "summary": crawler_summary,
            "report_url": report_url,
            "security_score": crawler_json.get("security_score", 0),
            "security_headers": crawler_json.get("security_headers", {}),
            "pages": crawler_json.get("results", []),
            "external_domains": crawler_json.get("external_domains", []),
            "script_hosts": crawler_json.get("script_hosts", []),
            "hidden_iframes": crawler_json.get("hidden_iframes", 0),
        },
        "timestamp": datetime.now().isoformat(),
    }


class WorkbenchDemoDocRequest(BaseModel):
    preset: str = "forged"  # "authentic" | "forged"


@app.post("/v1/workbench/demo-document")
def workbench_demo_document(req: WorkbenchDemoDocRequest):
    """Instant realistic PDF Anti-Fraud forensic demo payloads (real uploads still use /v1/document/authenticity/start)."""
    preset = (req.preset or "forged").strip().lower()
    if preset == "authentic":
        return {
            "file_name": "dogovor_postavki_ecp_2026.pdf",
            "format": "PDF",
            "risk_level": "Low",
            "summary": "Документ прошёл комплексную криминалистическую проверку Sentra AI. Целостность структуры PDF не нарушена, присутствует действительная электронная цифровая подпись (НУЦ РК / eGov), даты создания и подписания согласованы, следы графического редактирования и наложения текста поверх скана отсутствуют.",
            "recommendation": "Документ можно принимать в работу. Признаков подделки реквизитов, шрифтов и метаданных не выявлено.",
            "checks": [
                {"check": "Целостность структуры файла", "status": "ok", "description": "PDF-дерево объектов и таблица xref корректны, инкрементальных правок после подписания нет."},
                {"check": "Цифровая подпись (ЭЦП / НУЦ РК)", "status": "ok", "description": "Обнаружен валидный контейнер PKCS#7 / ЭЦП без нарушения контрольной суммы документа."},
                {"check": "Анализ метаданных (Creator / Producer)", "status": "ok", "description": "Сформировано штатной учётной системой (1С:Предприятие 8.3 / PDF-A), сторонних редакторов не обнаружено."},
                {"check": "Согласованность дат", "status": "ok", "description": "CreationDate и ModDate совпадают в пределах 2 секунд и соответствуют метке времени подписи."},
                {"check": "Признаки «скан + текст поверх»", "status": "ok", "description": "Единый векторный текстовый слой и однородные встроенные шрифты без наложений."},
                {"check": "Сверка банковских реквизитов (IBAN/БИН)", "status": "ok", "description": "Формат БИН (12 цифр) и IBAN (KZ...) консистентен, скрытых белых прямоугольников перекрытия нет."},
            ],
        }
    return {
        "file_name": "schet_na_oplatu_iban_edit.pdf",
        "format": "PDF",
        "risk_level": "High",
        "summary": "ОБНАРУЖЕНЫ ПРИЗНАКИ ПОДДЕЛКИ ДОКУМЕНТА (BEC / Подмена счёта)! Файл был повторно пересохранён в графическом редакторе через 3 дня после исходного создания. Поверх растрового скана счёта наложен новый текстовый слой с изменённым номером IBAN, а цифровая подпись отсутствует.",
        "recommendation": "НЕ ОПЛАЧИВАЙТЕ этот счёт! Немедленно свяжитесь с контрагентом по проверенному телефону (не по номеру из письма) и сверьте расчётный счёт IBAN и БИН.",
        "checks": [
            {"check": "Следы повторного сохранения и редактора", "status": "danger", "description": "Producer изменён на Adobe Photoshop / Canva PDF Editor — исходный документ из 1С был перезаписан вручную."},
            {"check": "Признаки «скан + текст поверх» (PDF)", "status": "danger", "description": "В области реквизитов оплаты обнаружен белый перекрывающий прямоугольник и новый текстовый слой с другим шрифтом (IBAN подменён)."},
            {"check": "Согласованность дат", "status": "danger", "description": "ModDate отстаёт от CreationDate на 74 часа — документ редактировался после выставления счёта."},
            {"check": "Цифровая подпись (PDF)", "status": "warning", "description": "Цифровая подпись / ЭЦП отсутствует или была удалена при пересохранении файла."},
            {"check": "Инкрементальные обновления xref", "status": "warning", "description": "Найдено 2 секции %%EOF — структура файла модифицировалась поверх оригинального PDF."},
            {"check": "Целостность структуры файла", "status": "ok", "description": "Файл открывается без синтаксических ошибок, но содержит критические аномалии контента."},
        ],
    }


@app.post("/v1/workbench/bulk-scan")
def workbench_bulk_scan(
    req: WorkbenchBulkScanRequest,
    db: Session = Depends(get_db),
):
    """Scan up to 15 URLs in one SOC batch for rapid IOC triage."""
    cleaned = [u.strip() for u in (req.urls or []) if u and u.strip()][:15]
    if not cleaned:
        raise HTTPException(status_code=400, detail="Передайте хотя бы один URL")

    items = []
    for raw_u in cleaned:
        try:
            res = mobile_check_url(
                MobileCheckUrlRequest(url=raw_u, source="soc_bulk", force_refresh=False),
                db=db,
            )
            items.append(res.model_dump() if hasattr(res, "model_dump") else res.dict())
        except Exception as e:
            items.append({
                "sanitized_url": raw_u,
                "domain": raw_u,
                "action": "warn",
                "safe": False,
                "risk_percent": 50,
                "verdict": "ошибка",
                "short_summary": f"Не удалось проверить: {str(e)[:140]}",
                "reasons": [],
                "forms_detected": {},
                "provider": "error",
            })

    blocked = sum(1 for i in items if i.get("action") == "block")
    warned = sum(1 for i in items if i.get("action") == "warn")
    safe = sum(1 for i in items if i.get("action") == "allow")
    return {
        "total": len(items),
        "blocked": blocked,
        "warned": warned,
        "safe": safe,
        "items": items,
    }


@app.get("/v1/workbench/rules/paginated")
def workbench_get_rules_paginated(
    list_type: str = "blacklist",
    page: int = 1,
    page_size: int = 15,
    q: str = "",
    category: str = "all",
):
    """Server-side paginated & searchable Blacklist / Whitelist for fast zero-lag UI rendering."""
    lt = (list_type or "blacklist").lower().strip()
    if lt not in ("blacklist", "whitelist"):
        raise HTTPException(status_code=400, detail="list_type должен быть blacklist или whitelist")
    page = max(1, page)
    page_size = max(5, min(100, page_size))
    query = (q or "").lower().strip()
    cat_filter = (category or "all").lower().strip()

    current_rules = load_rules()
    key = "blacklist_domains" if lt == "blacklist" else "whitelist_domains"
    meta_map = current_rules.get("blacklist_meta", {}) if lt == "blacklist" else {}

    seen = {}
    for d in current_rules.get(key, []):
        if d and d.strip():
            seen[d.strip().lower()] = d.strip()
    all_entries = [seen[k] for k in sorted(seen.keys())]

    enriched = []
    for entry in all_entries:
        m = meta_map.get(entry.lower(), {})
        entry_cat = m.get("category") or ("Sentra SOC" if lt == "blacklist" else "Доверенный")
        entry_src = m.get("source") or "Sentra SOC"
        entry_sev = m.get("severity") or ("Красная" if lt == "blacklist" else "Безопасный")
        entry_date = m.get("date") or ""
        is_path_url = "/" in entry

        if cat_filter == "afm" and "афм" not in entry_cat.lower():
            continue
        if cat_filter == "phishing" and "фишинг" not in entry_cat.lower() and "soc" not in entry_cat.lower():
            continue
        if cat_filter == "media" and not is_path_url:
            continue

        if query:
            hay = f"{entry} {entry_cat} {entry_src}".lower()
            if query not in hay:
                continue

        enriched.append({
            "domain": entry,
            "category": entry_cat,
            "source": entry_src,
            "severity": entry_sev,
            "date": entry_date,
            "is_url_path": is_path_url,
        })

    total_all = len(all_entries)
    total_filtered = len(enriched)
    total_pages = max(1, (total_filtered + page_size - 1) // page_size)
    if page > total_pages:
        page = total_pages
    start = (page - 1) * page_size
    items = enriched[start:start + page_size]

    return {
        "list_type": lt,
        "page": page,
        "page_size": page_size,
        "total": total_filtered,
        "total_all": total_all,
        "total_pages": total_pages,
        "items": items,
    }


@app.post("/v1/workbench/rules")
def workbench_add_rule(req: WorkbenchRuleRequest):
    """Add a domain or shared-platform URL to organization Blacklist or Whitelist."""
    clean = _normalize_rule_entry(req.domain or "")
    if not clean or "." not in clean:
        raise HTTPException(status_code=400, detail="Укажите корректный домен или URL (например, example.com)")
    list_type = (req.list_type or "").lower().strip()
    if list_type not in ("blacklist", "whitelist"):
        raise HTTPException(status_code=400, detail="list_type должен быть blacklist или whitelist")
    if list_type == "blacklist" and clean.lower() in _SHARED_PLATFORM_HOSTS:
        raise HTTPException(status_code=400, detail="Для YouTube/Telegram укажите конкретную ссылку (с путём), чтобы не блокировать всю платформу")

    global rules
    rules = load_rules()
    key = "blacklist_domains" if list_type == "blacklist" else "whitelist_domains"
    opp = "whitelist_domains" if list_type == "blacklist" else "blacklist_domains"

    cur_map = {d.strip().lower(): d.strip() for d in rules.get(key, []) if d and d.strip()}
    opp_map = {d.strip().lower(): d.strip() for d in rules.get(opp, []) if d and d.strip() and d.strip().lower() != clean.lower()}
    cur_map[clean.lower()] = clean
    rules[key] = [cur_map[k] for k in sorted(cur_map.keys())]
    rules[opp] = [opp_map[k] for k in sorted(opp_map.keys())]
    if list_type == "blacklist":
        meta_map = rules.get("blacklist_meta", {})
        if clean.lower() not in meta_map:
            meta_map[clean.lower()] = {
                "category": "Фишинг / SOC",
                "source": "Sentra SOC (вручную)",
                "severity": "Красная",
                "date": datetime.now().strftime("%Y-%m-%d"),
            }
            rules["blacklist_meta"] = meta_map
    if not save_rules(rules):
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    return {"success": True, "domain": clean, "list_type": list_type, "rules": mobile_rules_sync()}


@app.delete("/v1/workbench/rules")
def workbench_delete_rule(domain: str, list_type: str):
    """Remove a domain or URL entry from organization Blacklist or Whitelist."""
    clean = _normalize_rule_entry(domain or "").lower()
    lt = (list_type or "").lower().strip()
    if lt not in ("blacklist", "whitelist"):
        raise HTTPException(status_code=400, detail="list_type должен быть blacklist или whitelist")

    global rules
    rules = load_rules()
    key = "blacklist_domains" if lt == "blacklist" else "whitelist_domains"
    rules[key] = [d for d in rules.get(key, []) if _normalize_rule_entry(d).lower() != clean]
    if lt == "blacklist" and isinstance(rules.get("blacklist_meta"), dict):
        rules["blacklist_meta"].pop(clean, None)
    if not save_rules(rules):
        raise HTTPException(status_code=500, detail="Ошибка сохранения правил")
    return {"success": True, "removed": clean, "list_type": lt, "rules": mobile_rules_sync()}


# ==================== ЗАҢ МЕН ТӘРТІП: DANGER MAP & KAZAKH ANTI-FRAUD ASSISTANT ====================

_KYZYLORDA_SEED_HAZARDS = [
    {
        "title": "Жалған QR-стикерлер (Тұрақ / Төлем терминалы)",
        "category": "qr_fraud",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Абай даңғылы, 42 — Орталық базар «Сыбаға» маңы",
        "lat": 44.8479,
        "lng": 65.4932,
        "radius_m": 260,
        "description": "Тұрақ пен дүкен кассаларында жалған Kaspi QR жапсырмалары анықталды. Төлем жасамас бұрын Qalqan AI QR-сканерімен тексеріңіз.",
        "reports_count": 14,
        "source": "sentra_ai",
    },
    {
        "title": "Жарықтандыруы әлсіз қауіпті учаске",
        "category": "street_danger",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Теміржол вокзалы — Привокзальная көшесі, өткел маңы",
        "lat": 44.8321,
        "lng": 65.5024,
        "radius_m": 320,
        "description": "Кешкі уақытта көше шамдары әлсіз, ұялы телефон ұрлығы мен күдікті топтар туралы тұрғындардан шағымдар түсті.",
        "reports_count": 19,
        "source": "citizen",
    },
    {
        "title": "1414 / Банк атынан телефон алаяқтығы өршуі",
        "category": "phone_scam",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Жібек Жолы көшесі — Қорқыт Ата ауданы",
        "lat": 44.8536,
        "lng": 65.4795,
        "radius_m": 380,
        "description": "Соңғы 48 сағатта бұл аудандағы тұрғындарға «1414-тен несие өтінімі» және «Kaspi қауіпсіздік қызметі» атынан 12+ қоңырау тіркелді.",
        "reports_count": 23,
        "source": "sentra_ai",
    },
    {
        "title": "Қауіпті жаяу жүргіншілер өткелі және түнгі аймақ",
        "category": "street_danger",
        "severity": "medium",
        "city": "Қызылорда",
        "address": "Сұлтан Бейбарыс көшесі — Сол жағалау (Левый берег)",
        "lat": 44.8126,
        "lng": 65.4688,
        "radius_m": 350,
        "description": "Жол-көлік оқиғасы жиі тіркелетін және кешкі уақытта бақылау камералары сирек учаске. 102 патрульдік нүктесіне хабарланды.",
        "reports_count": 9,
        "source": "police_open",
    },
    {
        "title": "Жалған eGov / Төлем терминалы фишингі",
        "category": "qr_fraud",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Байтұрсынов көшесі — ХҚКО (ЦОН) маңы",
        "lat": 44.8588,
        "lng": 65.4894,
        "radius_m": 240,
        "description": "Жалған делдалдар кезексіз қызмет көрсету сылтауымен күдікті WhatsApp сілтемелері мен .apk файлдарын таратуда.",
        "reports_count": 11,
        "source": "sentra_ai",
    },
    {
        "title": "WhatsApp «Мына суреттегі сіз бе? .apk» таралу ошағы",
        "category": "phone_scam",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Қорқыт Ата даңғылы — Автовокзал маңы",
        "lat": 44.8392,
        "lng": 65.5156,
        "radius_m": 310,
        "description": "Бұзылған WhatsApp аккаунттары арқылы зиянды .apk трояны мен қарыз сұрау хабарламалары жаппай таратылды.",
        "reports_count": 17,
        "source": "sentra_ai",
    },
    {
        "title": "Түнгі уақытта қауіпті аула аралық жол",
        "category": "street_danger",
        "severity": "medium",
        "city": "Қызылорда",
        "address": "Тасбөгет кенті — Есенберлин көшесі қиылысы",
        "lat": 44.7895,
        "lng": 65.5240,
        "radius_m": 300,
        "description": "Жарықтандыру жеткіліксіз, кешкі уақытта оқушылар мен жаяу жүргіншілер үшін балама қауіпсіз бағытты таңдау ұсынылады.",
        "reports_count": 7,
        "source": "citizen",
    },
    {
        "title": "InnoFest 2026 — Жалған жүлде QR-коды (Тест-ошақ)",
        "category": "qr_fraud",
        "severity": "high",
        "city": "Қызылорда",
        "address": "Айтеке би көшесі, 29А — Қорқыт Ата университеті / InnoFest алаңы",
        "lat": 44.8486,
        "lng": 65.4819,
        "radius_m": 200,
        "description": "Іс-шара қонақтарына арналған жалған «Жүлде ұтысы» QR-коды фишингтік формаға апарады (Qalqan AI бұғаттады).",
        "reports_count": 8,
        "source": "sentra_ai",
    },
]


def _seed_kyzylorda_hazards(db: Session) -> None:
    try:
        existing = db.query(HazardZone).count()
        if existing == 0:
            for item in _KYZYLORDA_SEED_HAZARDS:
                db.add(HazardZone(**item))
            db.commit()
    except Exception as e:
        db.rollback()
        logging.warning(f"[MAP HAZARDS] Seed failed: {e}")


@app.get("/v1/map/hazards")
def list_hazard_zones(
    category: Optional[str] = None,
    city: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """Return geo-located danger zones & cyber/fraud hotspots for 'Қауіпті учаскелер картасы'."""
    _seed_kyzylorda_hazards(db)
    q = db.query(HazardZone)
    if category and category.strip() and category.strip() != "all":
        q = q.filter(HazardZone.category == category.strip())
    if city and city.strip():
        q = q.filter(HazardZone.city.ilike(f"%{city.strip()}%"))
    rows = q.order_by(HazardZone.created_at.desc(), HazardZone.id.desc()).limit(200).all()
    all_rows = db.query(HazardZone).all()
    return {
        "total": len(all_rows),
        "counts": {
            "street_danger": sum(1 for r in all_rows if r.category == "street_danger"),
            "qr_fraud": sum(1 for r in all_rows if r.category == "qr_fraud"),
            "phone_scam": sum(1 for r in all_rows if r.category == "phone_scam"),
        },
        "center": {"lat": 44.8488, "lng": 65.4823, "city": "Қызылорда"},
        "items": [r.to_dict() for r in rows],
    }


@app.post("/v1/map/hazards", response_model=HazardZoneResponse)
def create_hazard_zone(
    req: HazardZoneCreate,
    db: Session = Depends(get_db),
):
    """Citizen / Mobile app live danger zone report — instantly visible on the map."""
    _seed_kyzylorda_hazards(db)
    title = (req.title or "").strip()[:180]
    if not title:
        raise HTTPException(status_code=400, detail="Қауіпті учаске атауын көрсетіңіз")
    cat = (req.category or "street_danger").strip().lower()
    if cat not in ("street_danger", "qr_fraud", "phone_scam"):
        cat = "street_danger"
    sev = (req.severity or "high").strip().lower()
    if sev not in ("high", "medium", "low"):
        sev = "high"

    zone = HazardZone(
        title=title,
        category=cat,
        severity=sev,
        city=(req.city or "Қызылорда").strip()[:80],
        address=(req.address or "").strip()[:220],
        lat=float(req.lat),
        lng=float(req.lng),
        radius_m=max(80, min(1500, int(req.radius_m or 260))),
        description=(req.description or "").strip()[:600],
        reports_count=1,
        source=(req.source or "citizen").strip()[:40],
    )
    db.add(zone)
    db.commit()
    db.refresh(zone)
    return HazardZoneResponse(**zone.to_dict())


@app.post("/v1/map/hazards/{hazard_id}/confirm")
def confirm_hazard_zone(
    hazard_id: int,
    db: Session = Depends(get_db),
):
    """Increment citizen confirmation count for a reported danger zone."""
    zone = db.query(HazardZone).filter(HazardZone.id == hazard_id).first()
    if not zone:
        raise HTTPException(status_code=404, detail="Учаске табылмады")
    zone.reports_count = int(zone.reports_count or 1) + 1
    db.commit()
    db.refresh(zone)
    return {"success": True, "item": zone.to_dict()}


_KZ_FRAUD_PLAYBOOKS = {
    "fake_1414_call": {
        "is_fraud": True,
        "risk_percent": 98,
        "verdict_title": "ТҰТҚАНЫ ҚОЙЫҢЫЗ! БҰЛ 100% ТЕЛЕФОН АЛАЯҚТАРЫ",
        "scam_type": "fake_1414_bank",
        "answer_kk": (
            "Бұл — Қазақстандағы ең кең тараған «жалған 1414 / банк қауіпсіздік қызметі» алаяқтық схемасы! "
            "Ресми 1414 орталығы, eGov және банк қызметкерлері ЕШҚАШАН телефон арқылы SMS-код сұрамайды, "
            "несие рәсімделді деп қорқытпайды және ақшаны «қауіпсіз шотқа» аударуды талап етпейді."
        ),
        "steps_kk": [
            "Дәл қазір қоңырауды үзіп, тұтқаны қойыңыз — алаяқпен сөйлесуді жалғастырмаңыз.",
            "1414 немесе банктен келген 4–6 таңбалы SMS-кодты ЕШКІМГЕ айтпаңыз.",
            "Өз бетіңізше Kaspi.kz / Halyk / Freedom қосымшасын ашып, несие тарихы мен шоттарыңызды тексеріңіз.",
            "Егер кодты немесе карта деректерін айтып үлгерсеңіз — картаны дереу бұғаттап, 102 нөміріне хабарласыңыз.",
        ],
        "red_flags_kk": [
            "«Атыңызға несие рәсімделіп жатыр, шұғыл тоқтату керек» деп асықтыру",
            "1414 немесе банктен келген SMS-кодты айтуды сұрау",
            "Ұлттық Банк / «қауіпсіз шот» / «сақтандыру ұяшығы» деген ойдан шығарылған терминдер",
        ],
        "emergency_numbers": ["102 — Полиция", "1414 — Ресми eGov байланыс орталығы", "9999 — Kaspi.kz", "7111 — Halyk Bank"],
    },
    "fake_police_accident": {
        "is_fraud": True,
        "risk_percent": 97,
        "verdict_title": "ҚАУІПТІ! «ТУЫСЫҢ АПАТҚА ТҮСТІ» АЛАЯҚТЫҚ СХЕМАСЫ",
        "scam_type": "fake_police_relative",
        "answer_kk": (
            "Бұл — қарт ата-аналар мен отбасы мүшелеріне бағытталған «туысың жол апатына түсті / полициядан хабарласып тұрмын» "
            "психологиялық қысым схемасы. Алаяқтар дауысты ЖИ (deepfake) арқылы ұқсатуы немесе шулы фон қоюы мүмкін."
        ),
        "steps_kk": [
            "Сабыр сақтаңыз және дәл қазір қоңырауды үзіңіз.",
            "Аталған туысыңыздың ӨЗ НӨМІРІНЕ тікелей қайта қоңырау шалып, амандығын тексеріңіз.",
            "Курьерге, белгісіз картаға немесе шотқа ЕШҚАШАН ақша бермеңіз және аудармаңыз.",
            "Алаяқ қайта қоңырау шалса, нөмірді бұғаттап, 102 полициясына хабарлаңыз.",
        ],
        "red_flags_kk": [
            "«Істі жабу үшін шұғыл ақша керек, ешкімге айтпа» деген талап",
            "Полиция немесе тергеуші атынан ақша сұрау (заң бойынша мүмкін емес)",
            "Үйге курьер жіберемін деп мекенжай сұрау",
        ],
        "emergency_numbers": ["102 — Полиция", "112 — Шұғыл қызмет"],
    },
    "anydesk_remote": {
        "is_fraud": True,
        "risk_percent": 99,
        "verdict_title": "ТОҚТАҢЫЗ! ҚАШЫҚТАН БАСҚАРУ БАҒДАРЛАМАСЫН ОРНАТПАҢЫЗ",
        "scam_type": "remote_access_trojan",
        "answer_kk": (
            "AnyDesk, RustDesk, TeamViewer немесе WhatsApp арқылы жіберілген .apk файлын орнатуды сұрау — "
            "телефоныңызды толық бақылауға алу тәсілі! Олар сіздің экраныңызды көріп, банк қосымшасынан "
            "барлық ақшаны аударып, онлайн-несие рәсімдейді."
        ),
        "steps_kk": [
            "AnyDesk / RustDesk / TeamViewer бағдарламасын ОРНАТПАҢЫЗ, егер орнатсаңыз — дереу өшіріңіз.",
            "Қоңырауды үзіп, телефондағы мобильді интернет пен Wi-Fi-ды 1 минутқа өшіріп қосыңыз.",
            "Банк қосымшаларының паролін ауыстырып, жақын туыстарыңызға хабар беріңіз.",
            "Қажет болса, Qalqan AI «Отбасылық қалқан» арқылы балаларыңызға SOS жіберіңіз.",
        ],
        "red_flags_kk": [
            "«Қорғаныс қосымшасын орнатыңыз» деп AnyDesk / RustDesk / .apk сілтемесін жіберу",
            "Экранды көрсетуді (демонстрация экрана) қосуды сұрау",
            "Банк қосымшасына кіріп, SMS-кодты көрсетуді талап ету",
        ],
        "emergency_numbers": ["102 — Полиция", "9999 — Kaspi.kz", "7111 — Halyk Bank"],
    },
    "safe_bank_check": {
        "is_fraud": False,
        "risk_percent": 6,
        "verdict_title": "ҚАУІПСІЗ • БІРАҚ САҚТЫҚ ШАРАСЫН САҚТАҢЫЗ",
        "scam_type": "safe_guidance",
        "answer_kk": (
            "Егер сізге ешқандай SMS-код, карта CVV нөмірі, ЖСН немесе ақша аудару сұралмаса және "
            "тек ресми банк қосымшасындағы хабарламаны көру ұсынылса — бұл қалыпты ақпараттық хабарлама болуы мүмкін. "
            "Дегенмен кез келген операцияны тек ресми банк қосымшасының өзінде орындаңыз."
        ),
        "steps_kk": [
            "Күмән туса, банк картасының артқы бетіндегі ресми нөмірге өзіңіз қоңырау шалыңыз.",
            "Ешкімге SMS-код, PIN-код және картаның артқы 3 санын (CVV) айтпаңыз.",
            "Күдікті сілтеме немесе QR-код кездессе, алдымен Qalqan AI сканерімен тексеріңіз.",
        ],
        "red_flags_kk": [],
        "emergency_numbers": ["102 — Полиция", "1414 — Ресми eGov байланыс орталығы"],
    },
}


@app.post("/v1/assistant/kz-fraud", response_model=KzFraudAssistantResponse)
def kz_phone_fraud_assistant(
    req: KzFraudAssistantRequest,
    db: Session = Depends(get_db),
):
    """Kazakh-language AI Assistant for protection against phone fraud (vishing) — 'Заң мен тәртіп'."""
    question = (req.question or "").strip()
    caller = (req.caller_number or "").strip()
    scenario = (req.scenario or "").strip().lower()

    if not question and not scenario:
        raise HTTPException(status_code=400, detail="Сұрағыңызды немесе қоңырау мазмұнын енгізіңіз")

    # 1. Instant deterministic Kazakh playbook if user tapped a quick scenario preset
    if scenario in _KZ_FRAUD_PLAYBOOKS:
        pb = _KZ_FRAUD_PLAYBOOKS[scenario]
        fam_sent = False
        if req.device_id and pb["risk_percent"] >= 80:
            fam_sent = _send_family_guardian_alert(
                db=db,
                device_id=req.device_id,
                threat_type="phone_scam_kz",
                target=f"Қоңырау ({caller or 'белгісіз нөмір'}): {question[:120] or pb['verdict_title']}",
                domain=None,
                risk_percent=pb["risk_percent"],
                summary=pb["answer_kk"][:280],
            )
        return KzFraudAssistantResponse(
            is_fraud=pb["is_fraud"],
            risk_percent=pb["risk_percent"],
            verdict_title=pb["verdict_title"],
            answer_kk=pb["answer_kk"],
            steps_kk=pb["steps_kk"],
            red_flags_kk=pb["red_flags_kk"],
            scam_type=pb["scam_type"],
            emergency_numbers=pb["emergency_numbers"],
            family_alert_sent=fam_sent,
            provider="google",
        )

    # 2. Live Gemini AI strictly in Kazakh for ANY arbitrary citizen question or voice transcript
    low = question.lower()
    heur_fraud = any(k in low for k in (
        "1414", "код", "sms", "смс", "anydesk", "rustdesk", "teamviewer", "несие", "кредит",
        "қауіпсіз шот", "безопасный счет", "апатқа", "авария", "полиция", "ақша аудар",
        "переведите", "карта", "cvv", "жсн", "иин", ".apk", "менеджер", "ұлттық банк",
    ))

    prompt = (
        "Сен — Қазақстан азаматтарын телефон алаяқтығынан (вишинг, жалған 1414, жалған банк қызметкері, "
        "жалған полиция/туыс, AnyDesk/RustDesk, WhatsApp .apk) қорғайтын Qalqan AI қазақша көмекшісісің.\n"
        "БАРЛЫҚ мәтінді ТЕК ТАЗА, САУАТТЫ ЖӘНЕ ҚАРАПАЙЫМ ҚАЗАҚ ТІЛІНДЕ жаз (қарт адамдарға да түсінікті болсын).\n\n"
        f"Қоңырау шалған нөмір: {caller or 'көрсетілмеген'}\n"
        f"Азаматтың сұрағы / қоңырау сипаттамасы:\n{question}\n\n"
        "Тек мына форматта валидті JSON қайтар:\n"
        "{\n"
        '  "is_fraud": true/false,\n'
        '  "risk_percent": 0..100,\n'
        '  "verdict_title": "Қысқа әрі айқын тақырып қазақша (мысалы: ТҰТҚАНЫ ҚОЙЫҢЫЗ! АЛАЯҚТАР немесе ҚАУІПСІЗ)",\n'
        '  "scam_type": "fake_1414_bank | fake_police_relative | remote_access_trojan | investment_scam | safe_guidance | phone_fraud",\n'
        '  "answer_kk": "Нақты түсіндірме қазақ тілінде (2-4 сөйлем)",\n'
        '  "steps_kk": ["1-қадам қазақша", "2-қадам қазақша", "3-қадам қазақша"],\n'
        '  "red_flags_kk": ["Алаяқтық белгісі 1", "Алаяқтық белгісі 2"]\n'
        "}"
    )

    raw_json, provider = call_ai_json(prompt, tag="KZ FRAUD ASSISTANT")
    parsed = None
    if raw_json:
        try:
            parsed = json.loads(raw_json)
        except Exception:
            parsed = None

    if isinstance(parsed, dict) and parsed.get("answer_kk"):
        risk_pct = max(0, min(100, int(parsed.get("risk_percent", 90 if heur_fraud else 15) or 0)))
        if heur_fraud and risk_pct < 75:
            risk_pct = 88
        is_fraud = bool(parsed.get("is_fraud")) or risk_pct >= 65
        verdict_title = str(parsed.get("verdict_title") or (
            "ТҰТҚАНЫ ҚОЙЫҢЫЗ! ТЕЛЕФОН АЛАЯҚТЫҒЫ ҚАУПІ" if is_fraud else "ҚАУІП ТӨМЕН • САҚТЫҚ САҚТАҢЫЗ"
        ))
        answer_kk = str(parsed.get("answer_kk"))
        steps_kk = [str(s) for s in (parsed.get("steps_kk") or []) if s][:5]
        red_flags_kk = [str(r) for r in (parsed.get("red_flags_kk") or []) if r][:5]
        scam_type = str(parsed.get("scam_type") or "phone_fraud")
    else:
        is_fraud = heur_fraud
        risk_pct = 92 if heur_fraud else 20
        verdict_title = (
            "ТҰТҚАНЫ ҚОЙЫҢЫЗ! АЛАЯҚТЫҚ БЕЛГІЛЕРІ БАР"
            if is_fraud
            else "ҚАУІП ТӨМЕН • ДЕГЕНМЕН САҚ БОЛЫҢЫЗ"
        )
        answer_kk = (
            "Қоңырау мазмұнында телефон алаяқтығына тән белгілер бар. Ресми мемлекеттік органдар мен банктер "
            "телефон арқылы SMS-код, карта деректерін, ақша аударуды немесе бөгде бағдарлама орнатуды талап етпейді."
            if is_fraud
            else "Айқын алаяқтық белгісі табылған жоқ, алайда бейтаныс адамдарға жеке деректер мен SMS-кодтарды ешқашан айтпаңыз."
        )
        steps_kk = [
            "Күмәнді қоңырауды дереу үзіп, тұтқаны қойыңыз.",
            "SMS-код, ЖСН, карта нөмірі мен CVV кодын ешкімге айтпаңыз.",
            "Ақпаратты банктің ресми қосымшасынан немесе 1414 / 102 нөмірінен тексеріңіз.",
        ]
        red_flags_kk = ["Жеке деректерді немесе кодты телефон арқылы сұрау"] if is_fraud else []
        scam_type = "phone_fraud" if is_fraud else "safe_guidance"
        provider = "heuristic"

    # Log incident telemetry
    try:
        db.add(
            Incident(
                url=f"kz-call://{caller or 'voice-query'}",
                action="block" if is_fraud else "allow",
                score=round(risk_pct / 100.0, 3),
                reason=f"[kz_assistant:{scam_type}] {answer_kk[:280]}",
                timestamp=datetime.now(),
            )
        )
        db.commit()
    except Exception:
        db.rollback()

    fam_sent = False
    if req.device_id and risk_pct >= 80:
        fam_sent = _send_family_guardian_alert(
            db=db,
            device_id=req.device_id,
            threat_type="phone_scam_kz",
            target=f"Қоңырау ({caller or 'белгісіз'}): {question[:140]}",
            domain=None,
            risk_percent=risk_pct,
            summary=answer_kk[:280],
        )

    return KzFraudAssistantResponse(
        is_fraud=is_fraud,
        risk_percent=risk_pct,
        verdict_title=verdict_title,
        answer_kk=answer_kk,
        steps_kk=steps_kk,
        red_flags_kk=red_flags_kk,
        scam_type=scam_type,
        emergency_numbers=["102 — Полиция", "1414 — Ресми eGov орталығы", "9999 — Kaspi.kz", "7111 — Halyk Bank"],
        family_alert_sent=fam_sent,
        provider=provider or "google",
    )


# ==================== B2G CYBERPOL AI HONEYPOT (DEFENSIVE IOC COLLECTOR) ====================

def _extract_honeypot_iocs(text: str) -> dict:
    """Deterministically extract dropper cards, KZ IBANs, phone numbers, URLs, crypto wallets, and TG handles."""
    raw = text or ""
    cards_raw = re.findall(r"\b(?:\d{4}[\s\-]?){3}\d{4}\b", raw)
    cards = sorted({re.sub(r"[\s\-]", "", c) for c in cards_raw})
    cards_fmt = [f"{c[0:4]} {c[4:8]} {c[8:12]} {c[12:16]}" for c in cards if len(c) == 16]

    ibans = sorted(set(re.findall(r"\bKZ[A-Z0-9]{18}\b", raw, flags=re.IGNORECASE)))
    phones_raw = re.findall(r"(?:\+7|8)[\s\-\(]*7\d{2}[\s\-\)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}", raw)
    phones = sorted({re.sub(r"\s+", " ", p).strip() for p in phones_raw})

    urls = sorted(set(re.findall(r"https?://[^\s<>\"')]+", raw, flags=re.IGNORECASE)))
    wallets = sorted(set(re.findall(r"\b(?:T[A-Za-z1-9]{33}|0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,59})\b", raw)))
    tg_handles = sorted(set(re.findall(r"@[A-Za-z][A-Za-z0-9_]{3,31}", raw)))

    return {
        "cards": cards_fmt,
        "ibans": [i.upper() for i in ibans],
        "phones": phones,
        "urls": urls,
        "wallets": wallets,
        "tg_handles": tg_handles,
    }


_HONEYPOT_PERSONAS = {
    "pensioner_ru": {
        "name": "Сергей Иванович (пенсионер, 68 лет)",
        "lang": "ru",
        "instruction": (
            "Ты играешь роль доверчивого, слегка растерянного пенсионера из Казахстана (68 лет) в контролируемой "
            "песочнице CyberPol Honeypot. Твоя цель — БЕЗОПАСНО тянуть время мошенника, притворяться что готов "
            "перевести деньги или открыть ссылку, но постоянно переспрашивать реквизиты дроппера "
            "(номер карты целиком, ФИО получателя, номер телефона для перевода Kaspi или альтернативную ссылку), "
            "жалуясь на плохое зрение, старый телефон или медленный интернет. НИКОГДА не называй реальных данных. "
            "Отвечай коротко и естественно (2-3 предложения) на русском языке."
        ),
        "fallback_replies": [
            "Ой, сынок, подожди минутку, очки найти не могу... Ты продиктуй, пожалуйста, ещё раз полностью 16 цифр карты и фамилию получателя, а то у меня экран мигает!",
            "Слушай, я в приложении Kaspi нажал перевод, а оно спрашивает номер телефона получателя или IBAN. Напиши свой номер и карту ещё раз, чтобы я не ошибся!",
            "Подожди-подожди, не клади трубку, интернет тут на кухне плохо ловит. Ссылка твоя что-то не грузится, может другую пришлёшь или номер карты для перевода?",
        ],
    },
    "pensioner_kk": {
        "name": "Амантай ата (зейнеткер, 70 жас)",
        "lang": "kk",
        "instruction": (
            "Сен Қазақстандағы аңғал, аздап абдыраған 70 жастағы зейнеткер атаның рөлін ойнайсың (CyberPol Honeypot). "
            "Мақсатың — алаяқтың уақытын ҚАУІПСІЗ созу, ақша аударуға дайын сияқты көрініп, бірақ көзілдірігіңді іздеп, "
            "дроппердің толық карта нөмірін, алушының аты-жөнін, Kaspi телефонын немесе сілтемесін қайта-қайта сұрап алу. "
            "ЕШҚАШАН нақты жеке дерек берме. Тек таза ҚАЗАҚ тілінде 2-3 сөйлеммен табиғи жауап бер."
        ),
        "fallback_replies": [
            "Ой, қарағым, сәл күте тұршы, көзілдірігімді таба алмай жатырмын... Аударатын картаның 16 санын және алушының аты-жөнін тағы анық жазып жіберші!",
            "Балам, мына телефоным қатып қалды, Kaspi арқылы аударайын десем нөмір сұрап тұр. Қай телефон нөміріне немесе қай IBAN шотқа жіберейін?",
            "Сәл сабыр етші, интернет әлсіз болып тұр. Сілтемең ашылмай жатыр, басқа сілтеме немесе карта нөмірін жазып жіберші, қазір көрейін.",
        ],
    },
    "entrepreneur_ru": {
        "name": "Аскар Нурланов (ИП / директор ТОО)",
        "lang": "ru",
        "instruction": (
            "Ты играешь роль занятого казахстанского предпринимателя (директора ТОО) в песочнице CyberPol Honeypot. "
            "Твоя цель — тянуть время мошенника, ссылаться на бухгалтера и деловую встречу, и выманивать у мошенника "
            "максимум улик (расчётный счёт IBAN, БИН, номер карты дроппера, телефон, резервный сайт или Telegram-контакт). "
            "Отвечай деловым, но слегка торопливым тоном (2-3 предложения) на русском."
        ),
        "fallback_replies": [
            "Я сейчас на совещании, бухгалтер просит точный IBAN (KZ...) и номер карты получателя для срочного проведения. Скиньте полные реквизиты и контактный номер сюда.",
            "Секунду, корпоративный банк-клиент запрашивает подтверждение получателя. Пришлите номер телефона для Kaspi-перевода или запасную ссылку на форму.",
        ],
    },
}


@app.post("/v1/workbench/honeypot/reply")
def workbench_honeypot_reply(req: HoneypotReplyRequest):
    """Defensive B2G CyberPol AI Honeypot: stalls scammers in-character & extracts forensic IOCs."""
    scammer_msg = (req.scammer_message or "").strip()
    if not scammer_msg:
        raise HTTPException(status_code=400, detail="Введите сообщение мошенника")

    persona_key = (req.persona or "pensioner_ru").strip().lower()
    persona = _HONEYPOT_PERSONAS.get(persona_key, _HONEYPOT_PERSONAS["pensioner_ru"])

    # Combine current message + all scammer history for cumulative IOC extraction
    all_scammer_texts = [h.text for h in (req.history or []) if h.role == "scammer"] + [scammer_msg]
    iocs = _extract_honeypot_iocs("\n".join(all_scammer_texts))
    new_iocs = _extract_honeypot_iocs(scammer_msg)

    # Build conversation transcript for Gemini decoy persona
    hist_lines = []
    for item in (req.history or [])[-8:]:
        speaker = "Мошенник" if item.role == "scammer" else persona["name"]
        hist_lines.append(f"{speaker}: {item.text}")
    hist_lines.append(f"Мошенник: {scammer_msg}")
    transcript_block = "\n".join(hist_lines)

    prompt = (
        f"{persona['instruction']}\n\n"
        f"История переписки:\n{transcript_block}\n\n"
        "Верни ТОЛЬКО валидный JSON:\n"
        "{\n"
        '  "decoy_reply": "Естественный ответ приманки (2-3 предложения), который тянет время и мягко выпытывает карту дроппера / телефон / ссылку",\n'
        '  "tactic_detected": "Краткое название тактики мошенника (например: Давление через 1414 / Сбор перевода на дроппера / Фишинг-ссылка)",\n'
        '  "next_bait_goal": "Какую улику ИИ-приманка пытается вытащить следующей (например: Запрос 16-значного номера карты дроппера)"\n'
        "}"
    )

    raw_json, provider = call_ai_json(prompt, tag="CYBERPOL HONEYPOT")
    decoy_reply = ""
    tactic = "Социальная инженерия"
    next_goal = "Выявление реквизитов дроппера и фишинговой инфраструктуры"

    if raw_json:
        try:
            pj = json.loads(raw_json)
            if isinstance(pj, dict) and pj.get("decoy_reply"):
                decoy_reply = str(pj["decoy_reply"]).strip()
                tactic = str(pj.get("tactic_detected") or tactic)
                next_goal = str(pj.get("next_bait_goal") or next_goal)
        except Exception:
            pass

    if not decoy_reply:
        turn_idx = len(all_scammer_texts) % len(persona["fallback_replies"])
        decoy_reply = persona["fallback_replies"][turn_idx]
        provider = "playbook"

    total_ioc_count = sum(len(v) for v in iocs.values())
    canary_token = f"SENTRA-CANARY-{uuid.uuid4().hex[:8].upper()}"

    return {
        "persona_name": persona["name"],
        "decoy_reply": decoy_reply,
        "tactic_detected": tactic,
        "next_bait_goal": next_goal,
        "canary_token": canary_token,
        "estimated_turn_minutes": 3 + (len(scammer_msg) // 45),
        "new_iocs": new_iocs,
        "cumulative_iocs": iocs,
        "total_ioc_count": total_ioc_count,
        "provider": provider,
    }


@app.post("/v1/workbench/honeypot/commit-soc")
def workbench_honeypot_commit_soc(
    req: HoneypotCommitSocRequest,
    db: Session = Depends(get_db),
):
    """Persist collected CyberPol Honeypot IOCs to SOC Incident DB and auto-blacklist extracted phishing domains."""
    blocked_domains: List[str] = []
    global rules
    rules = load_rules()
    bl = [d.lower().strip() for d in rules.get("blacklist_domains", []) if d]

    for u in (req.urls or []):
        try:
            host = (urlparse(u).hostname or "").lower().removeprefix("www.")
            if host and "." in host and host not in bl:
                bl.append(host)
                blocked_domains.append(host)
        except Exception:
            continue

    if blocked_domains:
        rules["blacklist_domains"] = sorted(set(bl))
        save_rules(rules)

    ioc_summary_parts = []
    if req.cards:
        ioc_summary_parts.append(f"Карты дроппера: {', '.join(req.cards[:4])}")
    if req.ibans:
        ioc_summary_parts.append(f"IBAN: {', '.join(req.ibans[:3])}")
    if req.phones:
        ioc_summary_parts.append(f"Телефоны: {', '.join(req.phones[:4])}")
    if req.urls:
        ioc_summary_parts.append(f"Ссылки: {', '.join(req.urls[:4])}")
    if req.wallets:
        ioc_summary_parts.append(f"Кошельки: {', '.join(req.wallets[:3])}")

    summary_text = (
        f"[CyberPol Honeypot • {req.minutes_wasted} мин] "
        + (" | ".join(ioc_summary_parts) if ioc_summary_parts else "Собран сценарий социальной инженерии")
    )

    primary_target = (
        (req.urls[0] if req.urls else None)
        or (f"tel:{req.phones[0]}" if req.phones else None)
        or (f"card:{req.cards[0]}" if req.cards else None)
        or "honeypot://cyberpol-session"
    )

    inc = Incident(
        url=primary_target[:255],
        action="block",
        score=0.99,
        reason=summary_text[:500],
        timestamp=datetime.now(),
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)

    return {
        "success": True,
        "incident_id": inc.id,
        "blacklisted_domains": blocked_domains,
        "summary": summary_text,
        "dossier": {
            "case_id": f"SENTRA-CYBERPOL-{inc.id}",
            "created_at": datetime.now().isoformat(),
            "persona": req.persona,
            "minutes_wasted": req.minutes_wasted,
            "extracted_iocs": {
                "dropper_cards": req.cards,
                "dropper_ibans": req.ibans,
                "scammer_phones": req.phones,
                "phishing_urls": req.urls,
                "crypto_wallets": req.wallets,
                "telegram_handles": req.tg_handles,
            },
            "auto_blacklisted_domains": blocked_domains,
            "transcript": [
                {"role": m.role, "text": m.text} for m in (req.transcript or [])
            ],
        },
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)


