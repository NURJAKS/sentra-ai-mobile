from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime

class UserBase(BaseModel):
    username: str
    email: Optional[str] = None
    sector: str = "Public"

class UserCreate(UserBase):
    password: str
    role_id: Optional[int] = None

class PlanBase(BaseModel):
    name: str
    daily_limit: int
    has_ai: int
    has_api: int
    has_bulk: int

class PlanResponse(PlanBase):
    id: int
    class Config:
        from_attributes = True

class UserResponse(UserBase):
    id: int
    role_id: Optional[int]
    plan_id: Optional[int]
    status: str
    is_verified: int
    daily_scans_count: int = 0
    created_at: datetime
    role_name: Optional[str] = None
    plan_name: Optional[str] = None

    class Config:
        from_attributes = True

class UserRoleUpdate(BaseModel):
    role_id: int

class PermissionResponse(BaseModel):
    id: int
    name: str
    description: Optional[str]

    class Config:
        from_attributes = True

class RoleResponse(BaseModel):
    id: int
    name: str
    description: Optional[str]
    permissions: List[PermissionResponse] = []

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str

class TokenData(BaseModel):
    username: Optional[str] = None

class URLRequest(BaseModel):
    url: str

class PaymentAnalysisRequest(BaseModel):
    request_id: Optional[str] = None
    url: Optional[str] = None
    html_snippet: str = Field(default="", max_length=30000)
    html_hash: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None

class PaymentAnalysisResponse(BaseModel):
    request_id: Optional[str] = None
    safe: bool
    score: float
    reasons: List[str]
    explain: Dict[str, Any]

class URLResponse(BaseModel):
    action: str  # allow, warn, block
    score: float  # 0-1
    reason: str
    incident_id: Optional[int] = None

class IncidentResponse(BaseModel):
    id: int
    url: str
    action: str
    score: float
    reason: Optional[str]
    timestamp: str


class MobileCheckUrlRequest(BaseModel):
    url: str
    source: Optional[str] = "mobile"  # link_gatekeeper, chrome_shield, manual
    force_refresh: Optional[bool] = False
    device_id: Optional[str] = None


class MobileSmsCheckRequest(BaseModel):
    sender: Optional[str] = ""
    message: str
    app_source: Optional[str] = "sms"  # sms, whatsapp, telegram, share, manual
    device_id: Optional[str] = None


class MobileSmsCheckResponse(BaseModel):
    verdict: str  # safe, suspicious, scam
    risk_percent: int
    is_scam: bool
    category: str = "general"
    explanation: str
    reasons: List[str] = []
    extracted_links: List[str] = []
    provider: str = "heuristic"
    family_alert_sent: bool = False


class FamilyPairRequest(BaseModel):
    pairing_code: str
    device_id: str
    protected_name: Optional[str] = "Родитель"
    protected_phone: Optional[str] = None


class FamilyPairResponse(BaseModel):
    success: bool
    guardian_name: str
    protected_name: str
    message: str


class FamilyAlertRequest(BaseModel):
    device_id: str
    threat_type: str = "url"  # url, sms_1414, apk_install, test
    target: str
    risk_percent: int = 95
    summary: Optional[str] = None


class MobileCheckUrlResponse(BaseModel):
    sanitized_url: str
    domain: str
    action: str  # allow, warn, block
    safe: bool
    risk_percent: int
    verdict: str
    short_summary: str
    reasons: List[str] = []
    safety_points: List[str] = []
    forms_detected: Dict[str, Any] = {}
    cached: bool = False
    provider: str = "rules"
    incident_id: Optional[int] = None


class MobileReportRequest(BaseModel):
    target: str
    target_type: Optional[str] = "url"  # url or telegram
    reason: Optional[str] = None


class TelegramChannelAnalyzeRequest(BaseModel):
    target: str  # @channel, t.me/channel, or t.me/+invite


class TelegramMessagesAnalyzeRequest(BaseModel):
    messages: List[str]
    sender_hint: Optional[str] = None


class TelegramCheckResponse(BaseModel):
    id: Optional[int] = None
    target: str
    check_type: str  # public_channel, private_invite, forwarded_messages, screenshot
    verdict: str  # safe, suspicious, scam
    risk_percent: int
    title: Optional[str] = None
    explanation: str
    reasons: List[str] = []
    extracted_links: List[str] = []
    metadata: Dict[str, Any] = {}
    provider: str = "heuristic"
    timestamp: Optional[str] = None


class HazardZoneCreate(BaseModel):
    title: str
    category: str = "street_danger"  # street_danger, qr_fraud, phone_scam
    severity: str = "high"  # high, medium, low
    city: str = "Қызылорда"
    address: Optional[str] = ""
    lat: float = 44.8488
    lng: float = 65.4823
    radius_m: int = 260
    description: Optional[str] = ""
    source: Optional[str] = "citizen"


class HazardZoneResponse(BaseModel):
    id: int
    title: str
    category: str
    severity: str
    city: str
    address: str = ""
    lat: float
    lng: float
    radius_m: int
    description: str = ""
    reports_count: int
    source: str
    created_at: Optional[str] = None


class KzFraudAssistantRequest(BaseModel):
    question: str
    caller_number: Optional[str] = ""
    scenario: Optional[str] = None
    device_id: Optional[str] = None


class KzFraudAssistantResponse(BaseModel):
    is_fraud: bool
    risk_percent: int
    verdict_title: str
    answer_kk: str
    steps_kk: List[str] = []
    red_flags_kk: List[str] = []
    scam_type: str = "phone_fraud"
    emergency_numbers: List[str] = ["102 — Полиция", "1414 — Бірыңғай байланыс орталығы"]
    family_alert_sent: bool = False
    provider: str = "google"


class HoneypotHistoryItem(BaseModel):
    role: str  # "scammer" | "decoy"
    text: str


class HoneypotReplyRequest(BaseModel):
    scammer_message: str
    persona: str = "pensioner_ru"  # pensioner_ru | pensioner_kk | entrepreneur_ru
    history: List[HoneypotHistoryItem] = []


class HoneypotCommitSocRequest(BaseModel):
    persona: str = "pensioner_ru"
    minutes_wasted: int = 0
    cards: List[str] = []
    ibans: List[str] = []
    phones: List[str] = []
    urls: List[str] = []
    wallets: List[str] = []
    tg_handles: List[str] = []
    transcript: List[HoneypotHistoryItem] = []








