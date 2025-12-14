import socket
import dns.resolver
from typing import Tuple

def check_dns_exists(domain: str) -> bool:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        resolver.resolve(domain, 'A')
        return True
    except Exception:
        try:
            socket.gethostbyname(domain)
            return True
        except socket.gaierror:
            return False
