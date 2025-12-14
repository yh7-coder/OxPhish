from app.models.response_models import DomainIntelResult
from app.utils.whois_tools import get_whois_data

HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "ws",
    "icu", "buzz", "fun", "click", "link", "win", "bid", "stream",
    "download", "work", "date", "racing", "accountant", "review",
    "cricket", "party", "science", "trade", "webcam", "faith", "loan",
}

SUSPICIOUS_TLDS = {
    "online", "site", "website", "info", "club", "vip", "shop", "store",
    "live", "space", "life", "world", "email", "zone", "today", "rocks",
    "ninja", "guru", "money", "cash", "gold",
}

TRUSTED_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "co", "io", "ai",
    "app", "dev", "uk", "de", "fr", "it", "es", "nl", "ch", "at", "au",
    "nz", "jp", "kr", "sg", "hk",
}

def get_domain_intel(domain: str, tld: str) -> DomainIntelResult:
    tld_reputation = "Neutral"
    if tld in HIGH_RISK_TLDS:
        tld_reputation = f"High Risk (.{tld})"
    elif tld in SUSPICIOUS_TLDS:
        tld_reputation = f"Suspicious (.{tld})"
    elif tld in TRUSTED_TLDS:
        tld_reputation = f"Trusted (.{tld})"
    
    domain_age_days, registrar, registration_date, expiration_date, whois_error = get_whois_data(domain)
    
    reg_date_str = None
    exp_date_str = None
    if registration_date:
        reg_date_str = registration_date.isoformat() if hasattr(registration_date, 'isoformat') else str(registration_date)
    if expiration_date:
        exp_date_str = expiration_date.isoformat() if hasattr(expiration_date, 'isoformat') else str(expiration_date)
    
    return DomainIntelResult(
        domain_age_days=domain_age_days,
        registrar=registrar,
        tld_reputation=tld_reputation,
        registration_date=reg_date_str,
        expiration_date=exp_date_str,
        whois_error=whois_error
    )
