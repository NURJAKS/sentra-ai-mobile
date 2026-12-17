from sqlalchemy import Column, Integer, String, Float, DateTime, Text, ForeignKey, Table
from sqlalchemy.orm import relationship
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.sql import func
from datetime import datetime

Base = declarative_base()

# Association table for roles and permissions
role_permissions = Table(
    'role_permissions', Base.metadata,
    Column('role_id', Integer, ForeignKey('roles.id'), primary_key=True),
    Column('permission_id', Integer, ForeignKey('permissions.id'), primary_key=True)
)

class Role(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    description = Column(String, nullable=True)
    
    permissions = relationship("Permission", secondary=role_permissions, back_populates="roles")
    users = relationship("User", back_populates="user_role")

class Permission(Base):
    __tablename__ = "permissions"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    description = Column(String, nullable=True)
    
    roles = relationship("Role", secondary=role_permissions, back_populates="permissions")

class Plan(Base):
    __tablename__ = "plans"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False) # Free, Pro, Business, Gov
    daily_limit = Column(Integer, default=20)
    has_ai = Column(Integer, default=0) # 0 false, 1 true
    has_api = Column(Integer, default=0)
    has_bulk = Column(Integer, default=0)
    
    users = relationship("User", back_populates="plan")

class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=True)
    hashed_password = Column(String, nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"))
    plan_id = Column(Integer, ForeignKey("plans.id"))
    sector = Column(String, default="Public", nullable=False) # Public, Business, Government
    status = Column(String, default="active", nullable=False) # active, pending, restricted
    is_verified = Column(Integer, default=0) # 0 for false, 1 for true
    is_active = Column(Integer, default=1)
    daily_scans_count = Column(Integer, default=0)
    last_scan_date = Column(DateTime, default=func.now())
    created_at = Column(DateTime, default=func.now())

    user_role = relationship("Role", back_populates="users")
    plan = relationship("Plan", back_populates="users")
    incidents = relationship("Incident", back_populates="owner")

class Incident(Base):
    __tablename__ = "incidents"
    
    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False)  # allow, warn, block
    score = Column(Float, nullable=False)    # confidence score 0-1
    reason = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=func.now(), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    owner = relationship("User", back_populates="incidents")
    
    def to_dict(self):
        return {
            "id": self.id,
            "url": self.url,
            "action": self.action,
            "score": self.score,
            "reason": self.reason,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None
        }

class PaymentCheck(Base):
    __tablename__ = "payment_checks"

    id = Column(Integer, primary_key=True, index=True)
    request_id = Column(String, nullable=True, index=True)
    url = Column(String, nullable=True, index=True)
    domain = Column(String, nullable=True, index=True)
    safe = Column(Integer, nullable=False, default=0)  # 1 safe, 0 unsafe
    score = Column(Float, nullable=False, default=0.0)
    reasons = Column(Text, nullable=True)  # JSON string
    meta = Column(Text, nullable=True)     # JSON string
    html_hash = Column(String, nullable=True)
    timestamp = Column(DateTime, default=func.now(), nullable=False)


class InvoiceCheck(Base):
    __tablename__ = "invoice_checks"
    
    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String, nullable=False, unique=True, index=True)
    filename = Column(String, nullable=True)
    doc_hash = Column(String, nullable=False, index=True)  # SHA256 hash
    status = Column(String, nullable=False, index=True)  # accepted, suspicious, rejected
    score = Column(Float, nullable=False)  # 0-100
    invoice_data = Column(Text, nullable=True)  # JSON string with invoice details
    checks = Column(Text, nullable=True)  # JSON string with check results
    reasons = Column(Text, nullable=True)  # JSON string with reasons
    recommendations = Column(Text, nullable=True)  # JSON string with recommendations
    user_id = Column(String, nullable=True, index=True)  # For future user tracking
    decision = Column(String, nullable=True)  # User decision: approved, rejected, pending
    comments = Column(Text, nullable=True)  # User comments
    timestamp = Column(DateTime, default=func.now(), nullable=False, index=True)
    
    def to_dict(self):
        import json
        return {
            "id": self.id,
            "analysis_id": self.analysis_id,
            "filename": self.filename,
            "doc_hash": self.doc_hash,
            "status": self.status,
            "score": self.score,
            "invoice_data": json.loads(self.invoice_data) if self.invoice_data else None,
            "checks": json.loads(self.checks) if self.checks else None,
            "reasons": json.loads(self.reasons) if self.reasons else None,
            "recommendations": json.loads(self.recommendations) if self.recommendations else None,
            "user_id": self.user_id,
            "decision": self.decision,
            "comments": self.comments,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None
        }


class DomainCache(Base):
    __tablename__ = "domain_cache"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, unique=True, index=True, nullable=False)
    sanitized_url = Column(String, nullable=True)
    action = Column(String, nullable=False)  # allow, warn, block
    risk_percent = Column(Integer, nullable=False, default=0)
    verdict = Column(String, nullable=True)
    short_summary = Column(Text, nullable=True)
    reasons = Column(Text, nullable=True)  # JSON array
    forms_detected = Column(Text, nullable=True)  # JSON object
    provider = Column(String, nullable=True)
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now(), nullable=False, index=True)

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "domain": self.domain,
            "sanitized_url": self.sanitized_url,
            "action": self.action,
            "risk_percent": self.risk_percent,
            "verdict": self.verdict,
            "short_summary": self.short_summary,
            "reasons": json.loads(self.reasons) if self.reasons else [],
            "forms_detected": json.loads(self.forms_detected) if self.forms_detected else {},
            "provider": self.provider,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class TelegramCheck(Base):
    __tablename__ = "telegram_checks"

    id = Column(Integer, primary_key=True, index=True)
    target = Column(String, nullable=False, index=True)
    check_type = Column(String, nullable=False, index=True)  # public_channel, private_invite, forwarded_messages, screenshot
    verdict = Column(String, nullable=False)  # safe, suspicious, scam
    risk_percent = Column(Integer, nullable=False, default=0)
    title = Column(String, nullable=True)
    explanation = Column(Text, nullable=True)
    reasons = Column(Text, nullable=True)  # JSON array
    extracted_links = Column(Text, nullable=True)  # JSON array
    metadata_json = Column(Text, nullable=True)  # JSON object
    provider = Column(String, nullable=True)
    timestamp = Column(DateTime, default=func.now(), nullable=False, index=True)

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "target": self.target,
            "check_type": self.check_type,
            "verdict": self.verdict,
            "risk_percent": self.risk_percent,
            "title": self.title,
            "explanation": self.explanation,
            "reasons": json.loads(self.reasons) if self.reasons else [],
            "extracted_links": json.loads(self.extracted_links) if self.extracted_links else [],
            "metadata": json.loads(self.metadata_json) if self.metadata_json else {},
            "provider": self.provider,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class FamilyLink(Base):
    """Guardian Mode pairing between a parent's Android device and a child's Telegram chat."""
    __tablename__ = "family_links"

    id = Column(Integer, primary_key=True, index=True)
    pairing_code = Column(String, unique=True, index=True, nullable=False)
    guardian_chat_id = Column(String, index=True, nullable=False)
    guardian_name = Column(String, nullable=True)
    protected_device_id = Column(String, index=True, nullable=True)
    protected_name = Column(String, nullable=True, default="Мама / Родитель")
    protected_phone = Column(String, nullable=True)
    is_paired = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=func.now(), nullable=False)
    paired_at = Column(DateTime, nullable=True)


class FamilyAlert(Base):
    """High-risk alerts forwarded from a protected parent's phone to the guardian's Telegram bot."""
    __tablename__ = "family_alerts"

    id = Column(Integer, primary_key=True, index=True)
    family_link_id = Column(Integer, ForeignKey("family_links.id"), nullable=False, index=True)
    device_id = Column(String, index=True, nullable=False)
    threat_type = Column(String, nullable=False)  # url, sms_1414, apk_install, telegram, test
    target = Column(String, nullable=False)
    domain = Column(String, nullable=True, index=True)
    risk_percent = Column(Integer, nullable=False, default=90)
    summary = Column(Text, nullable=True)
    decision = Column(String, nullable=False, default="pending")  # pending, allowed, blocked
    created_at = Column(DateTime, default=func.now(), nullable=False)


class HazardZone(Base):
    """Geo-located danger zones and cyber/fraud hotspots for 'Заң мен тәртіп' Map."""

    __tablename__ = "hazard_zones"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    category = Column(String, nullable=False, index=True)  # street_danger, qr_fraud, phone_scam
    severity = Column(String, nullable=False, default="high")  # high, medium, low
    city = Column(String, nullable=False, default="Қызылорда")
    address = Column(String, nullable=True)
    lat = Column(Float, nullable=False)
    lng = Column(Float, nullable=False)
    radius_m = Column(Integer, nullable=False, default=260)
    description = Column(Text, nullable=True)
    reports_count = Column(Integer, nullable=False, default=1)
    source = Column(String, nullable=False, default="citizen")  # citizen, sentra_ai, police_open
    created_at = Column(DateTime, default=func.now(), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "city": self.city,
            "address": self.address or "",
            "lat": float(self.lat),
            "lng": float(self.lng),
            "radius_m": int(self.radius_m or 260),
            "description": self.description or "",
            "reports_count": int(self.reports_count or 1),
            "source": self.source or "citizen",
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }



