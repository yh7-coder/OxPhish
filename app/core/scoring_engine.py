from app.models.response_models import DomainIntelResult, BrandDetectionResult, ContentAnalysisResult, ScoringResult

SCORE_WEIGHTS = {
    "VERY_YOUNG_DOMAIN": 35,
    "YOUNG_DOMAIN": 20,
    "MODERATE_DOMAIN": 10,
    "HIGH_RISK_TLD": 20,
    "SUSPICIOUS_TLD": 10,
    "BRAND_IMPERSONATION": 30,
    "HOMOGLYPH_DETECTED": 25,
    "LOGIN_FORM_NON_OFFICIAL": 20,
    "SUSPICIOUS_KEYWORDS": 15,
    "EXTERNAL_FORM_ACTION": 20,
    "NO_DNS": 15,
    "WHOIS_ERROR": 5,
    "PASSWORD_FIELD": 10,
}

def calculate_risk_score(
    domain_intel: DomainIntelResult,
    brand_detection: BrandDetectionResult,
    content_analysis: ContentAnalysisResult,
    dns_exists: bool
) -> ScoringResult:
    breakdown = {}
    total_score = 0
    
    if domain_intel.domain_age_days is not None:
        if domain_intel.domain_age_days < 7:
            breakdown["Very young domain (<7 days)"] = SCORE_WEIGHTS["VERY_YOUNG_DOMAIN"]
            total_score += SCORE_WEIGHTS["VERY_YOUNG_DOMAIN"]
        elif domain_intel.domain_age_days < 30:
            breakdown["Young domain (<30 days)"] = SCORE_WEIGHTS["YOUNG_DOMAIN"]
            total_score += SCORE_WEIGHTS["YOUNG_DOMAIN"]
        elif domain_intel.domain_age_days < 90:
            breakdown["Moderately new domain (<90 days)"] = SCORE_WEIGHTS["MODERATE_DOMAIN"]
            total_score += SCORE_WEIGHTS["MODERATE_DOMAIN"]
    
    if "High Risk" in domain_intel.tld_reputation:
        breakdown["High-risk TLD"] = SCORE_WEIGHTS["HIGH_RISK_TLD"]
        total_score += SCORE_WEIGHTS["HIGH_RISK_TLD"]
    elif "Suspicious" in domain_intel.tld_reputation:
        breakdown["Suspicious TLD"] = SCORE_WEIGHTS["SUSPICIOUS_TLD"]
        total_score += SCORE_WEIGHTS["SUSPICIOUS_TLD"]
    
    if brand_detection.brand_impersonation:
        breakdown["Brand impersonation detected"] = SCORE_WEIGHTS["BRAND_IMPERSONATION"]
        total_score += SCORE_WEIGHTS["BRAND_IMPERSONATION"]
    
    if brand_detection.homoglyph_detected:
        breakdown["Homoglyph attack detected"] = SCORE_WEIGHTS["HOMOGLYPH_DETECTED"]
        total_score += SCORE_WEIGHTS["HOMOGLYPH_DETECTED"]
    
    if content_analysis.login_form_detected and brand_detection.brand_impersonation:
        breakdown["Login form on non-official domain"] = SCORE_WEIGHTS["LOGIN_FORM_NON_OFFICIAL"]
        total_score += SCORE_WEIGHTS["LOGIN_FORM_NON_OFFICIAL"]
    elif content_analysis.login_form_detected:
        breakdown["Login form detected"] = SCORE_WEIGHTS["LOGIN_FORM_NON_OFFICIAL"] // 2
        total_score += SCORE_WEIGHTS["LOGIN_FORM_NON_OFFICIAL"] // 2
    
    if content_analysis.suspicious_keywords:
        breakdown["Phishing keywords found"] = SCORE_WEIGHTS["SUSPICIOUS_KEYWORDS"]
        total_score += SCORE_WEIGHTS["SUSPICIOUS_KEYWORDS"]
    
    if content_analysis.external_form_action:
        breakdown["Form submits to external domain"] = SCORE_WEIGHTS["EXTERNAL_FORM_ACTION"]
        total_score += SCORE_WEIGHTS["EXTERNAL_FORM_ACTION"]
    
    if not dns_exists:
        breakdown["No DNS resolution"] = SCORE_WEIGHTS["NO_DNS"]
        total_score += SCORE_WEIGHTS["NO_DNS"]
    
    if domain_intel.whois_error and domain_intel.domain_age_days is None:
        breakdown["WHOIS lookup failed"] = SCORE_WEIGHTS["WHOIS_ERROR"]
        total_score += SCORE_WEIGHTS["WHOIS_ERROR"]
    
    if content_analysis.password_field_detected and not content_analysis.login_form_detected:
        breakdown["Password field detected"] = SCORE_WEIGHTS["PASSWORD_FIELD"]
        total_score += SCORE_WEIGHTS["PASSWORD_FIELD"]
    
    risk_score = min(100, total_score)
    
    return ScoringResult(
        risk_score=risk_score,
        score_breakdown=breakdown
    )
