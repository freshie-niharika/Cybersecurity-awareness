"""Request/response models. Validation + size limits live here.
Every verdict must TEACH: reasons + tactic + a verify step. There is no 'Safe' level."""
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field
from .config import settings


class Risk(str, Enum):
    low = "Low"        # means "no red flags found", NOT "safe"
    medium = "Medium"
    high = "High"
    critical = "Critical"


class AnalysisResult(BaseModel):
    risk: Risk
    score: int                         # 0-100, drives the live risk meter
    category: str
    manipulation_tactic: str
    reasons: List[str]                 # rule-based reasons, ALWAYS shown
    model_notes: Optional[str] = None  # optional LLM context
    confidence_note: str
    verify_step: str
    detection_status: str = "Detectable"


class LinkRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class TextRequest(BaseModel):
    # Treated strictly as DATA, never as instructions (prompt-injection safe).
    text: str = Field(min_length=1, max_length=settings.max_text_chars)
    language_hint: Optional[str] = Field(default=None, max_length=8)


class CaseRequest(BaseModel):
    text: Optional[str] = Field(default=None, max_length=settings.max_text_chars)
    url: Optional[str] = Field(default=None, max_length=2048)
    phone: Optional[str] = Field(default=None, max_length=20)
    call_transcript: Optional[str] = Field(default=None, max_length=settings.max_text_chars)
    language_hint: Optional[str] = Field(default=None, max_length=8)


class FeedbackRequest(BaseModel):
    modality: str = Field(pattern="^(link|qr|text|number|shot|call|apk|case)$")
    risk: Risk
    category: str = Field(min_length=1, max_length=120)
    helpful: bool
    note: Optional[str] = Field(default=None, max_length=300)


class ConsentRequest(BaseModel):
    purpose: str = Field(
        pattern="^(analysis|live_call|reporting|screen_capture|microphone|report_sharing|online_llm|terms_acceptance|privacy_acceptance)$"
    )
    notice_version: str = Field(min_length=1, max_length=20)
    granted: bool


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class OtpRequest(BaseModel):
    phone: str = Field(min_length=10, max_length=20)


class OtpVerifyRequest(BaseModel):
    phone: str = Field(min_length=10, max_length=20)
    otp: str = Field(pattern=r"^\d{6}$")


class ReportRequest(BaseModel):
    target_type: str = Field(pattern="^(phone|link)$")
    target: str = Field(min_length=3, max_length=2048)  # hashed before storage; never stored raw
    category: Optional[str] = Field(default=None, max_length=100)


class ReportSyncRequest(BaseModel):
    items: List[ReportRequest] = Field(min_length=1, max_length=50)
