from pydantic import BaseModel
from typing import Optional, List, Dict
from enum import Enum

class VerdictType(str, Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    HIGH_RISK = "High Risk"
    PHISHING_LIKELY = "Phishing Likely"

class ConfidenceType(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

class Signals(BaseModel):
    domain_age_days: Optional[int] = None
    tld_reputation: str
    brand_impersonation: Optional[str] = None
    login_form_detected: bool
    ssl_issues: bool = False
    homoglyph_detected: bool = False
    suspicious_keywords: bool = False
    dns_exists: bool = True

class ScanResult(BaseModel):
    url: str
    domain: str
    risk_score: int
    verdict: VerdictType
    confidence: ConfidenceType
    signals: Signals
    indicators: List[str]
    recommendation: str
    scan_duration_ms: int

class ScanRequest(BaseModel):
    url: str

class ScanError(BaseModel):
    error: str
    details: Optional[str] = None

class UrlValidationResult(BaseModel):
    is_valid: bool
    error: Optional[str] = None
    url: str
    domain: str
    tld: str
    scheme: str
    dns_exists: bool

class DomainIntelResult(BaseModel):
    domain_age_days: Optional[int] = None
    registrar: Optional[str] = None
    tld_reputation: str
    registration_date: Optional[str] = None
    expiration_date: Optional[str] = None
    whois_error: bool = False

class BrandDetectionResult(BaseModel):
    brand_impersonation: Optional[str] = None
    homoglyph_detected: bool = False
    homoglyph_details: List[str] = []
    matched_patterns: List[str] = []

class ContentAnalysisResult(BaseModel):
    login_form_detected: bool = False
    password_field_detected: bool = False
    suspicious_keywords: bool = False
    keywords_found: List[str] = []
    page_title: str = ""
    meta_description: str = ""
    external_form_action: bool = False
    fetch_error: bool = False

class ScoringResult(BaseModel):
    risk_score: int
    score_breakdown: Dict[str, int] = {}
