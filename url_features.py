import re
from urllib.parse import urlparse
from domain_intelligence import extract_domain, lookup_domain_intelligence

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "secure",
    "banking",
    "update",
    "free",
    "account",
    "password",
    "signin",
    "wallet",
    "paypal",
    "confirm",
    "suspended",
    "urgent",
    "prize",
    "winner",
    "credential",
    "validate",
    "unlock",
    "billing",
    "refund",
)

SPECIAL_CHARS = set("%@!$&*=?#")

def extract_url_features(url: str, fetch_whois: bool = False, domain_age_override: float = None) -> list:
    """
    Extracts 6 features from a URL:
    1. URL length
    2. Number of dots
    3. Has HTTPS (1 or 0)
    4. Count of suspicious keywords
    5. Count of special characters
    6. Domain age in days
    """
    url_lower = url.lower()
    
    # 1. URL length
    url_length = len(url)
    
    # 2. Number of dots
    num_dots = url.count('.')
    
    # 3. Has HTTPS
    has_https = 1 if url_lower.startswith('https') else 0
    
    # 4. Count of suspicious keywords
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    
    # 5. Count of special characters
    special_chars_count = sum(1 for ch in url if ch in SPECIAL_CHARS)
    
    # 6. Domain age in days
    domain_age_days = 3650.0 # Default fallback (10 years)

    
    if domain_age_override is not None:
        domain_age_days = domain_age_override
    elif fetch_whois:
        try:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            domain = extract_domain(host)
            if domain:
                intel = lookup_domain_intelligence(domain)
                if intel and intel.lookup_ok and intel.age_days is not None:
                    domain_age_days = float(intel.age_days)
        except Exception:
            pass
            
    return [
        float(url_length),
        float(num_dots),
        float(has_https),
        float(kw_count),
        float(special_chars_count),
        float(domain_age_days)
    ]
