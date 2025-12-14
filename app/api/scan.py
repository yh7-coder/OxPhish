import time
from fastapi import APIRouter, HTTPException
from app.models.response_models import ScanRequest, ScanResult, ScanError
from app.core.url_validator import validate_url
from app.core.domain_intel import get_domain_intel
from app.core.brand_detection import detect_brand_impersonation
from app.core.content_analysis import analyze_content
from app.core.scoring_engine import calculate_risk_score
from app.core.verdict_builder import build_verdict

router = APIRouter()

@router.post("/scan", response_model=ScanResult)
async def scan_url(request: ScanRequest):
    start_time = time.time()
    
    validation = validate_url(request.url)
    
    if not validation.is_valid:
        raise HTTPException(
            status_code=400,
            detail={"error": validation.error, "details": f"URL validation failed: {validation.error}"}
        )
    
    domain_intel = get_domain_intel(validation.domain, validation.tld)
    brand_detection = detect_brand_impersonation(validation.domain)
    content_analysis = analyze_content(validation.url)
    
    scoring = calculate_risk_score(
        domain_intel=domain_intel,
        brand_detection=brand_detection,
        content_analysis=content_analysis,
        dns_exists=validation.dns_exists
    )
    
    scan_duration_ms = int((time.time() - start_time) * 1000)
    
    result = build_verdict(
        url=validation.url,
        validation=validation,
        domain_intel=domain_intel,
        brand_detection=brand_detection,
        content_analysis=content_analysis,
        scoring=scoring,
        scan_duration_ms=scan_duration_ms
    )
    
    return result

@router.get("/health")
async def health_check():
    return {"status": "healthy", "service": "OxPhish-Defender"}
