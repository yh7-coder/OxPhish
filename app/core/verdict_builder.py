from typing import List
from app.models.response_models import (
    ScanResult, VerdictType, ConfidenceType, Signals,
    UrlValidationResult, DomainIntelResult, BrandDetectionResult,
    ContentAnalysisResult, ScoringResult
)

def get_verdict(score: int) -> VerdictType:
    if score <= 25:
        return VerdictType.SAFE
    elif score <= 50:
        return VerdictType.SUSPICIOUS
    elif score <= 75:
        return VerdictType.HIGH_RISK
    return VerdictType.PHISHING_LIKELY

def get_confidence(
    domain_intel: DomainIntelResult,
    content_analysis: ContentAnalysisResult,
    validation: UrlValidationResult,
    score_breakdown: dict
) -> ConfidenceType:
    confidence_score = 0
    
    if not domain_intel.whois_error:
        confidence_score += 2
    if not content_analysis.fetch_error:
        confidence_score += 2
    if validation.dns_exists:
        confidence_score += 1
    
    indicators = len(score_breakdown)
    if indicators >= 3:
        confidence_score += 2
    elif indicators >= 1:
        confidence_score += 1
    
    if confidence_score >= 5:
        return ConfidenceType.HIGH
    elif confidence_score >= 3:
        return ConfidenceType.MEDIUM
    return ConfidenceType.LOW

def build_indicators(
    validation: UrlValidationResult,
    domain_intel: DomainIntelResult,
    brand_detection: BrandDetectionResult,
    content_analysis: ContentAnalysisResult,
    scoring: ScoringResult
) -> List[str]:
    indicators = []
    
    if domain_intel.domain_age_days is not None:
        if domain_intel.domain_age_days == 0:
            indicators.append("Domain registered today")
        elif domain_intel.domain_age_days < 7:
            indicators.append(f"Domain registered {domain_intel.domain_age_days} days ago")
        elif domain_intel.domain_age_days < 30:
            indicators.append(f"Domain is only {domain_intel.domain_age_days} days old")
    
    if "High Risk" in domain_intel.tld_reputation:
        indicators.append(f"Suspicious TLD commonly used in phishing (.{validation.tld})")
    elif "Suspicious" in domain_intel.tld_reputation:
        indicators.append(f"TLD has moderate risk reputation (.{validation.tld})")
    
    if brand_detection.brand_impersonation:
        indicators.append(f"Brand impersonation detected ({brand_detection.brand_impersonation})")
    
    if brand_detection.homoglyph_detected:
        indicators.append("Homoglyph attack detected - characters substituted to mimic legitimate domain")
        for detail in brand_detection.homoglyph_details[:2]:
            indicators.append(detail)
    
    if content_analysis.login_form_detected:
        if brand_detection.brand_impersonation:
            indicators.append(f"Login form detected on non-official {brand_detection.brand_impersonation} domain")
        else:
            indicators.append("Login form detected on this page")
    
    if content_analysis.suspicious_keywords and content_analysis.keywords_found:
        keyword_sample = ", ".join(content_analysis.keywords_found[:3])
        indicators.append(f"Phishing-related keywords found: {keyword_sample}")
    
    if content_analysis.external_form_action:
        indicators.append("Form submits data to a different domain")
    
    for pattern in brand_detection.matched_patterns[:2]:
        if not any(pattern in ind for ind in indicators):
            indicators.append(pattern)
    
    if not indicators and scoring.risk_score <= 25:
        indicators.append("No significant threat indicators detected")
        indicators.append("Domain appears to be legitimate")
    
    return indicators

def build_recommendation(verdict: VerdictType, brand_detection: BrandDetectionResult) -> str:
    if verdict == VerdictType.SAFE:
        return "This URL appears to be safe. However, always exercise caution when entering sensitive information online."
    
    elif verdict == VerdictType.SUSPICIOUS:
        return "This URL shows some suspicious characteristics. Proceed with caution and verify the legitimacy of this site before entering any personal information."
    
    elif verdict == VerdictType.HIGH_RISK:
        if brand_detection.brand_impersonation:
            return f"Warning: This site may be impersonating {brand_detection.brand_impersonation}. Do NOT enter any credentials or personal information. Access the official website directly by typing the address in your browser."
        return "This URL presents significant security concerns. We strongly recommend NOT interacting with this site. If you need to access this service, use the official website directly."
    
    else:
        if brand_detection.brand_impersonation:
            return f"DANGER: This is highly likely to be a phishing site impersonating {brand_detection.brand_impersonation}. Do NOT enter any credentials, payment information, or personal data. Report this site and access {brand_detection.brand_impersonation} directly."
        return "DANGER: This URL exhibits strong indicators of phishing or malicious activity. Do NOT enter any credentials or personal information. Leave this site immediately and report it as suspicious."

def build_verdict(
    url: str,
    validation: UrlValidationResult,
    domain_intel: DomainIntelResult,
    brand_detection: BrandDetectionResult,
    content_analysis: ContentAnalysisResult,
    scoring: ScoringResult,
    scan_duration_ms: int
) -> ScanResult:
    verdict = get_verdict(scoring.risk_score)
    confidence = get_confidence(domain_intel, content_analysis, validation, scoring.score_breakdown)
    indicators = build_indicators(validation, domain_intel, brand_detection, content_analysis, scoring)
    recommendation = build_recommendation(verdict, brand_detection)
    
    signals = Signals(
        domain_age_days=domain_intel.domain_age_days,
        tld_reputation=domain_intel.tld_reputation,
        brand_impersonation=brand_detection.brand_impersonation,
        login_form_detected=content_analysis.login_form_detected,
        ssl_issues=False,
        homoglyph_detected=brand_detection.homoglyph_detected,
        suspicious_keywords=content_analysis.suspicious_keywords,
        dns_exists=validation.dns_exists
    )
    
    return ScanResult(
        url=url,
        domain=validation.domain,
        risk_score=scoring.risk_score,
        verdict=verdict,
        confidence=confidence,
        signals=signals,
        indicators=indicators,
        recommendation=recommendation,
        scan_duration_ms=scan_duration_ms
    )
