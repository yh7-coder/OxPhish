import whois
from datetime import datetime
from typing import Tuple, Optional
import logging

logger = logging.getLogger(__name__)

def get_whois_data(domain: str) -> Tuple[Optional[int], Optional[str], Optional[datetime], Optional[datetime], bool]:
    try:
        w = whois.whois(domain)
        
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        expiration_date = w.expiration_date
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]
        
        registrar = w.registrar
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else None
        
        domain_age_days = None
        if creation_date:
            if isinstance(creation_date, datetime):
                delta = datetime.now() - creation_date
                domain_age_days = delta.days
        
        return domain_age_days, registrar, creation_date, expiration_date, False
        
    except Exception as e:
        logger.warning(f"WHOIS lookup failed for {domain}: {e}")
        return None, None, None, None, True
