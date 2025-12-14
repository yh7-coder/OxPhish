from urllib.parse import urlparse
from typing import Tuple

def extract_domain_parts(url: str) -> Tuple[str, str, str]:
    try:
        parsed = urlparse(url)
        domain = parsed.hostname or ""
        scheme = parsed.scheme or "https"
        
        parts = domain.split(".")
        tld = parts[-1] if len(parts) >= 2 else ""
        
        return domain.lower(), tld.lower(), scheme
    except Exception:
        return "", "", ""

def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url
