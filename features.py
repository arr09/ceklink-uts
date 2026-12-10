import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "bank", "gratis", "bansos",
    "paket", "kurir", "undangan", "secure", "account", "hadiah", "klik"
]

def extract_url_features(url: str) -> dict:
    parsed = urlparse(url.strip())
    hostname = parsed.hostname or ""
    full_lower = url.lower()

    has_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname) else 0
    subdomain_count = max(0, hostname.count(".") - 1) if not has_ip else 0
    keyword_hits = sum(1 for kw in SUSPICIOUS_WORDS if kw in full_lower)

    return {
        "url_length": len(url),
        "subdomain_count": subdomain_count,
        "has_ip": has_ip,
        "has_at_symbol": 1 if "@" in url else 0,
        "suspicious_keywords": keyword_hits,
        "is_https": 1 if parsed.scheme == "https" else 0,
        "has_hyphen": 1 if "-" in hostname else 0,
    }