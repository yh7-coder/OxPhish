from urllib.parse import urlparse
import re
from app.utils.dns_tools import check_dns_exists
from app.models.response_models import UrlValidationResult

VALID_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int",
    "co", "io", "ai", "app", "dev", "tech", "online", "site", "website",
    "info", "biz", "name", "pro", "mobi", "tel", "asia", "eu", "us", "uk",
    "de", "fr", "it", "es", "nl", "be", "ch", "at", "pl", "ru", "cn", "jp",
    "kr", "au", "nz", "br", "mx", "ar", "in", "za", "ae", "sg", "hk", "tw",
    "xyz", "top", "club", "vip", "shop", "store", "blog", "news", "live",
    "work", "money", "email", "link", "click", "win", "bid", "trade", "stream",
    "cloud", "digital", "media", "studio", "agency", "design", "solutions",
    "services", "systems", "network", "security", "software", "technology",
    "consulting", "ventures", "partners", "holdings", "capital", "finance",
    "banking", "insurance", "health", "care", "medical", "dental", "legal",
    "law", "attorney", "accountant", "tax", "investments", "realty", "properties",
    "travel", "tours", "vacations", "flights", "hotels", "rentals", "cafe",
    "restaurant", "pizza", "wine", "beer", "coffee", "kitchen", "cooking",
    "recipes", "fitness", "yoga", "golf", "football", "soccer", "basketball",
    "hockey", "racing", "games", "casino", "poker", "bet", "lotto",
    "tv", "video", "movie", "music", "radio", "audio", "photo", "pics",
    "gallery", "art", "fashion", "clothing", "shoes", "jewelry", "beauty",
    "hair", "makeup", "spa", "salon", "tattoo", "wedding", "gifts", "flowers",
    "toys", "baby", "kids", "family", "pet", "dog", "cat", "horse", "fish",
    "garden", "green", "eco", "bio", "organic", "farm", "food", "market",
    "exchange", "trading", "crypto", "bitcoin", "nft", "domains", "hosting",
    "page", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "ws", "icu", "buzz",
    "fun", "space", "life", "world", "global", "international", "center",
    "zone", "city", "town", "place", "land", "country", "earth", "today",
    "rocks", "ninja", "guru", "expert", "academy", "training", "courses",
    "education", "school", "university", "college", "institute", "foundation",
    "charity", "church", "community", "social", "dating", "singles",
    "chat", "forum", "support", "help", "guide", "how", "tips", "wiki",
    "coop", "jobs", "careers", "company", "business", "enterprises", "industries",
    "productions", "management", "marketing", "sales", "supply", "delivery",
    "express", "direct", "one", "plus", "group", "team", "members",
    "gold", "premium", "ultimate", "best", "new", "now",
    "run", "codes", "download", "tools", "builders",
}

def validate_url(input_url: str) -> UrlValidationResult:
    url = input_url.strip()
    
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    url_pattern = re.compile(
        r'^https?://'
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}\.?|'
        r'localhost|'
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        r'(?::\d+)?'
        r'(?:/?|[/?]\S+)?$', re.IGNORECASE)
    
    if not url_pattern.match(url):
        return UrlValidationResult(
            is_valid=False,
            error="Invalid URL format",
            url=url,
            domain="",
            tld="",
            scheme="",
            dns_exists=False
        )
    
    try:
        parsed = urlparse(url)
    except Exception:
        return UrlValidationResult(
            is_valid=False,
            error="Unable to parse URL",
            url=url,
            domain="",
            tld="",
            scheme="",
            dns_exists=False
        )
    
    domain = (parsed.hostname or "").lower()
    scheme = parsed.scheme
    parts = domain.split(".")
    
    if len(parts) < 2:
        return UrlValidationResult(
            is_valid=False,
            error="Invalid domain: missing TLD",
            url=url,
            domain=domain,
            tld="",
            scheme=scheme,
            dns_exists=False
        )
    
    tld = parts[-1]
    
    if len(tld) < 2 or len(tld) > 20:
        return UrlValidationResult(
            is_valid=False,
            error=f"Invalid TLD length: .{tld}",
            url=url,
            domain=domain,
            tld=tld,
            scheme=scheme,
            dns_exists=False
        )
    
    dns_exists = check_dns_exists(domain)
    
    if not dns_exists:
        return UrlValidationResult(
            is_valid=False,
            error="Domain does not resolve (no DNS records)",
            url=url,
            domain=domain,
            tld=tld,
            scheme=scheme,
            dns_exists=False
        )
    
    return UrlValidationResult(
        is_valid=True,
        url=url,
        domain=domain,
        tld=tld,
        scheme=scheme,
        dns_exists=True
    )
