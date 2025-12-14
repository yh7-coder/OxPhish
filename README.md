OxPhish-Defender | By Batcy
Professional phishing & scam URL analysis engine built with Python/FastAPI backend and pure HTML/CSS/JS frontend.

Overview
OxPhish-Defender is a professional-grade phishing detection engine that analyzes URLs using OSINT-style heuristics, brand impersonation detection, and advanced security analysis. It works fully offline without requiring paid APIs or external threat intelligence services.

Request:

{
"url": "https://example.com"
}

Response:

{
"url": "https://example.com",
"domain": "example.com",
"risk_score": 0-100,
"verdict": "Safe|Suspicious|High Risk|Phishing Likely",
"confidence": "Low|Medium|High",
"signals": {...},
"indicators": [...],
"recommendation": "..."
}

Analysis Features
URL Validation - DNS resolution, TLD verification
Domain Intelligence - WHOIS analysis, domain age, TLD reputation
Brand Detection - Typosquatting, homoglyph attacks, brand impersonation
Content Analysis - Login form detection, phishing keywords
Scoring Engine - Weighted risk calculation (0-100)
