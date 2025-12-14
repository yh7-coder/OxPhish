from typing import List, Tuple
from app.models.response_models import BrandDetectionResult

MAJOR_BRANDS = [
    {"name": "PayPal", "patterns": ["paypal", "paypa1", "payp4l", "paypai", "paypall", "paypaI", "pаypal", "payрal"]},
    {"name": "Google", "patterns": ["google", "g00gle", "googl3", "gooogle", "g0ogle", "goog1e", "googlе", "googIe"]},
    {"name": "Microsoft", "patterns": ["microsoft", "micr0soft", "microsft", "mlcrosoft", "microsofit", "microsоft"]},
    {"name": "Apple", "patterns": ["apple", "app1e", "appie", "аpple", "appIe", "4pple"]},
    {"name": "Amazon", "patterns": ["amazon", "amaz0n", "amazn", "аmazon", "arnazon", "amazоn"]},
    {"name": "Facebook", "patterns": ["facebook", "faceb00k", "facebok", "fаcebook", "facеbook"]},
    {"name": "Netflix", "patterns": ["netflix", "netf1ix", "netfiix", "nеtflix", "netfIix"]},
    {"name": "Instagram", "patterns": ["instagram", "1nstagram", "instagran", "instаgram", "instagrаm"]},
    {"name": "Twitter", "patterns": ["twitter", "tw1tter", "twtter", "twittеr", "twItter"]},
    {"name": "LinkedIn", "patterns": ["linkedin", "linkedln", "l1nkedin", "linkеdin", "linkedIn"]},
    {"name": "WhatsApp", "patterns": ["whatsapp", "whatsаpp", "what5app", "whatsаpp", "whаtsapp"]},
    {"name": "Chase", "patterns": ["chase", "chas3", "chаse", "сhase"]},
    {"name": "Wells Fargo", "patterns": ["wellsfargo", "wel1sfargo", "wellsf4rgo", "wеllsfargo"]},
    {"name": "Bank of America", "patterns": ["bankofamerica", "bank0famerica", "bankоfamerica"]},
    {"name": "Citibank", "patterns": ["citibank", "c1tibank", "citibnk", "сitibank"]},
    {"name": "Dropbox", "patterns": ["dropbox", "dr0pbox", "dropb0x", "drоpbox"]},
    {"name": "iCloud", "patterns": ["icloud", "ic1oud", "icl0ud", "іcloud"]},
    {"name": "Yahoo", "patterns": ["yahoo", "yah00", "уahoo", "yahоo"]},
    {"name": "Outlook", "patterns": ["outlook", "0utlook", "outl00k", "оutlook"]},
    {"name": "eBay", "patterns": ["ebay", "3bay", "еbay", "ebаy"]},
    {"name": "Coinbase", "patterns": ["coinbase", "c0inbase", "coinbаse", "сoinbase"]},
    {"name": "Binance", "patterns": ["binance", "b1nance", "binаnce", "bіnance"]},
    {"name": "Stripe", "patterns": ["stripe", "str1pe", "stripе", "strіpe"]},
    {"name": "Venmo", "patterns": ["venmo", "v3nmo", "vеnmo", "venmо"]},
    {"name": "Zelle", "patterns": ["zelle", "ze11e", "zеlle", "zellе"]},
]

HOMOGLYPH_MAP = {
    "a": ["а", "ą", "ạ", "α"],
    "b": ["ḅ", "ь", "β"],
    "c": ["ç", "ć", "с"],
    "d": ["ḍ", "đ", "ԁ"],
    "e": ["е", "ę", "ė", "ε", "ё"],
    "f": ["ғ", "ḟ"],
    "g": ["ǵ", "ġ", "ɡ"],
    "h": ["һ", "ḥ", "ħ"],
    "i": ["і", "ı", "ị"],
    "j": ["ј", "ʝ"],
    "k": ["ķ", "қ", "ḳ"],
    "l": ["ł", "ḷ"],
    "m": ["м", "ṃ"],
    "n": ["ń", "ņ", "п"],
    "o": ["о", "ọ", "ө", "θ"],
    "p": ["р", "ṗ", "ρ"],
    "q": ["ԛ", "ɋ"],
    "r": ["г", "ṛ", "ŕ"],
    "s": ["ś", "ş", "ṣ"],
    "t": ["ț", "ṭ", "τ"],
    "u": ["ụ", "ų", "υ", "ü"],
    "v": ["ν", "ṿ"],
    "w": ["ẉ", "ω", "ẁ"],
    "x": ["х", "×", "ẋ"],
    "y": ["ý", "ÿ", "у", "ɣ"],
    "z": ["ź", "ż", "ẓ"],
}

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]

def contains_homoglyphs(text: str) -> Tuple[bool, List[str]]:
    details = []
    
    for original, glyphs in HOMOGLYPH_MAP.items():
        for glyph in glyphs:
            if glyph in text:
                details.append(f"Character '{glyph}' may be substituting '{original}'")
    
    lower_text = text.lower()
    if any(c.isdigit() for c in lower_text):
        num_map = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}
        for brand in MAJOR_BRANDS:
            brand_lower = brand["name"].lower().replace(" ", "")
            text_normalized = lower_text
            for digit, letter in num_map.items():
                text_normalized = text_normalized.replace(digit, letter)
            
            if brand_lower in text_normalized and brand_lower not in lower_text:
                details.append(f"Possible number substitution for '{brand['name']}'")
    
    return len(details) > 0, details

def detect_brand_impersonation(domain: str) -> BrandDetectionResult:
    lower_domain = domain.lower()
    brand_impersonation = None
    matched_patterns = []
    
    for brand in MAJOR_BRANDS:
        brand_lower = brand["name"].lower().replace(" ", "")
        
        for pattern in brand["patterns"]:
            if pattern in lower_domain:
                is_official = (
                    lower_domain == f"{brand_lower}.com" or
                    lower_domain == f"www.{brand_lower}.com" or
                    lower_domain.endswith(f".{brand_lower}.com")
                )
                
                if not is_official:
                    brand_impersonation = brand["name"]
                    matched_patterns.append(pattern)
        
        if not brand_impersonation:
            domain_parts = lower_domain.replace("-", ".").split(".")
            for part in domain_parts:
                if len(part) >= 3:
                    dist = levenshtein_distance(part, brand_lower)
                    max_len = max(len(part), len(brand_lower))
                    similarity = 1 - dist / max_len
                    if 0.75 <= similarity < 1 and part != brand_lower:
                        brand_impersonation = brand["name"]
                        matched_patterns.append(f'Typosquatting: "{part}" similar to "{brand_lower}"')
    
    homoglyph_detected, homoglyph_details = contains_homoglyphs(domain)
    
    return BrandDetectionResult(
        brand_impersonation=brand_impersonation,
        homoglyph_detected=homoglyph_detected,
        homoglyph_details=homoglyph_details,
        matched_patterns=matched_patterns
    )
