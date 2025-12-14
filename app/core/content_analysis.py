import httpx
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from app.models.response_models import ContentAnalysisResult
import logging

logger = logging.getLogger(__name__)

PHISHING_KEYWORDS = [
    "verify", "verification", "confirm", "confirmation", "update", "suspend",
    "suspended", "locked", "unlock", "secure", "security", "account",
    "password", "credential", "login", "signin", "sign-in", "sign in",
    "urgent", "immediately", "expire", "expired", "expires", "limit",
    "limited", "unusual activity", "suspicious activity", "unauthorized",
    "validate", "validation", "restore", "reactivate", "identity",
    "ssn", "social security", "credit card", "banking", "wallet",
    "refund", "tax", "irs", "payment", "invoice", "receipt",
]

LOGIN_FORM_SELECTORS = [
    'input[type="password"]',
    'input[name*="pass"]',
    'input[name*="pwd"]',
    'input[id*="pass"]',
    'input[id*="pwd"]',
    'form[action*="login"]',
    'form[action*="signin"]',
    'form[action*="auth"]',
]

def analyze_content(url: str) -> ContentAnalysisResult:
    result = ContentAnalysisResult()
    
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        
        ssl_error = False
        try:
            with httpx.Client(timeout=8.0, follow_redirects=True, verify=True) as client:
                response = client.get(url, headers=headers)
        except httpx.ConnectError as e:
            if "SSL" in str(e) or "certificate" in str(e).lower():
                ssl_error = True
                with httpx.Client(timeout=8.0, follow_redirects=True, verify=False) as client:
                    response = client.get(url, headers=headers)
            else:
                raise
        
        if response.status_code != 200:
            result.fetch_error = True
            return result
        
        content_type = response.headers.get("content-type", "")
        if "text/html" not in content_type:
            return result
        
        html = response.text
        soup = BeautifulSoup(html, "html.parser")
        
        title_tag = soup.find("title")
        result.page_title = title_tag.get_text(strip=True) if title_tag else ""
        
        meta_desc = soup.find("meta", attrs={"name": "description"})
        result.meta_description = meta_desc.get("content", "") if meta_desc else ""
        
        body = soup.find("body")
        page_text = body.get_text(separator=" ", strip=True).lower() if body else ""
        
        for keyword in PHISHING_KEYWORDS:
            if keyword.lower() in page_text:
                result.keywords_found.append(keyword)
        
        result.suspicious_keywords = len(result.keywords_found) >= 3
        
        password_inputs = soup.select('input[type="password"]')
        if password_inputs:
            result.password_field_detected = True
            result.login_form_detected = True
        
        for selector in LOGIN_FORM_SELECTORS:
            try:
                if soup.select(selector):
                    result.login_form_detected = True
                    break
            except Exception:
                pass
        
        submit_buttons = soup.select('button[type="submit"], input[type="submit"]')
        if submit_buttons and result.password_field_detected:
            result.login_form_detected = True
        
        parsed_url = urlparse(url)
        current_host = parsed_url.hostname
        
        for form in soup.find_all("form"):
            action = form.get("action", "")
            if action:
                try:
                    if action.startswith("http"):
                        action_url = urlparse(action)
                        if action_url.hostname and action_url.hostname != current_host:
                            result.external_form_action = True
                except Exception:
                    pass
    
    except Exception as e:
        logger.warning(f"Content analysis failed for {url}: {e}")
        result.fetch_error = True
    
    return result
