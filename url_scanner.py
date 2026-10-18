"""
URL Scanner — heuristic checks for phishing-style indicators.

Educational tool only; not a substitute for browser safe-browsing or enterprise filters.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

from domain_intelligence import DomainIntel, extract_domain, lookup_domain_intelligence

# Common link shorteners (hostname only, lowercase)
SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "short.link",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "bl.ink",
    "soo.gd",
    "t.ly",
}

# Words often abused in phishing URLs (checked in full URL, lowercase)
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

# Characters that are unusual when many appear in path/query
SPECIAL_CHARS = set("%@!$&*=?#")


@dataclass
class UrlCheck:
    """One row in the URL scan report."""

    title: str
    status: str  # pass | warn | fail
    detail: str
    risk_points: int


@dataclass
class UrlScanReport:
    """Full scan result passed to the results template."""

    url: str
    normalized_url: str
    host: str
    domain: str | None
    domain_intel: DomainIntel | None
    risk_score: int
    verdict: str
    verdict_key: str  # safe | suspicious | phishing
    ai_verdict: str = "Unknown"
    ai_verdict_key: str = "unknown"
    ai_confidence: float = 0.0
    checks: list[UrlCheck] = field(default_factory=list)



def normalize_url(raw: str) -> str:
    """Trim input and add http:// when no scheme is present."""
    text = raw.strip()
    if not text:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    return text


def _parse_url(url: str) -> urlparse | None:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if not parsed.netloc:
        return None
    return parsed


def _host_is_ip(host: str) -> bool:
    host = host.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _count_subdomains(host: str) -> int:
    """Return subdomain label count (e.g. a.b.example.com -> 2)."""
    host = host.lower().split(":")[0]
    parts = host.split(".")
    if len(parts) <= 2:
        return 0
    return len(parts) - 2


def _count_special_chars(url: str) -> int:
    return sum(1 for ch in url if ch in SPECIAL_CHARS)


def _find_keywords(url_lower: str) -> list[str]:
    found = []
    for word in SUSPICIOUS_KEYWORDS:
        if word in url_lower:
            found.append(word)
    return found


def _verdict_from_score(score: int) -> tuple[str, str]:
    if score < 30:
        return "Safe", "safe"
    if score < 60:
        return "Suspicious", "suspicious"
    return "Likely Phishing", "phishing"


def check_https(parsed: urlparse) -> UrlCheck:
    if parsed.scheme.lower() == "https":
        return UrlCheck(
            "HTTPS",
            "pass",
            "Connection uses HTTPS (encrypted).",
            0,
        )
    return UrlCheck(
        "HTTPS",
        "fail",
        f"Scheme is '{parsed.scheme or 'missing'}' — no HTTPS. Phishing sites often use plain HTTP.",
        25,
    )


def check_url_length(url: str) -> UrlCheck:
    length = len(url)
    if length <= 75:
        return UrlCheck(
            "URL length",
            "pass",
            f"Length is {length} characters (typical range).",
            0,
        )
    if length <= 120:
        return UrlCheck(
            "URL length",
            "warn",
            f"Length is {length} characters — longer URLs can hide malicious paths.",
            12,
        )
    return UrlCheck(
        "URL length",
        "fail",
        f"Length is {length} characters — unusually long; may be used to confuse users.",
        22,
    )


def check_ip_host(parsed: urlparse) -> UrlCheck:
    host = parsed.hostname or ""
    if not host:
        return UrlCheck("IP-based host", "warn", "Could not read hostname.", 5)
    if _host_is_ip(host):
        return UrlCheck(
            "IP-based host",
            "fail",
            f"Hostname is an IP address ({host}). Legitimate sites usually use domain names.",
            30,
        )
    return UrlCheck(
        "IP-based host",
        "pass",
        f"Hostname is a domain name ({host}), not a raw IP.",
        0,
    )


def check_keywords(url_lower: str) -> UrlCheck:
    found = _find_keywords(url_lower)
    if not found:
        return UrlCheck(
            "Suspicious keywords",
            "pass",
            "No common phishing-related words detected in the URL.",
            0,
        )
    shown = ", ".join(found[:8])
    extra = f" (+{len(found) - 8} more)" if len(found) > 8 else ""
    points = min(35, 8 * len(found))
    status = "fail" if len(found) >= 3 else "warn"
    return UrlCheck(
        "Suspicious keywords",
        status,
        f"Found: {shown}{extra}.",
        points,
    )


def check_subdomains(parsed: urlparse) -> UrlCheck:
    host = parsed.hostname or ""
    count = _count_subdomains(host)
    if count <= 2:
        return UrlCheck(
            "Subdomains",
            "pass",
            f"{count} subdomain level(s) — within normal range.",
            0,
        )
    if count <= 4:
        return UrlCheck(
            "Subdomains",
            "warn",
            f"{count} subdomain levels — many nested names can mimic trusted brands.",
            15,
        )
    return UrlCheck(
        "Subdomains",
        "fail",
        f"{count} subdomain levels — excessive nesting is a common phishing trick.",
        25,
    )


def check_special_chars(url: str) -> UrlCheck:
    count = _count_special_chars(url)
    if count <= 5:
        return UrlCheck(
            "Special characters",
            "pass",
            f"{count} unusual symbol(s) in URL — looks normal.",
            0,
        )
    if count <= 12:
        return UrlCheck(
            "Special characters",
            "warn",
            f"{count} symbols like %, @, $ — may indicate encoding tricks or obfuscation.",
            12,
        )
    return UrlCheck(
        "Special characters",
        "fail",
        f"{count} special symbols — heavy encoding often hides the real destination.",
        20,
    )


def check_domain_age(intel: DomainIntel) -> UrlCheck:
    """Flag very new domains (< 30 days) as suspicious."""
    if not intel.lookup_ok:
        return UrlCheck(
            "Domain age",
            "warn",
            "WHOIS data unavailable.",
            8,
        )
    if intel.age_days is None:
        return UrlCheck(
            "Domain age",
            "warn",
            "Registration date not available in WHOIS.",
            8,
        )
    if intel.is_very_new:
        return UrlCheck(
            "Domain age",
            "fail",
            f"Domain is {intel.age_days} day(s) old (< 30 days) — often seen with phishing sites.",
            20,
        )
    return UrlCheck(
        "Domain age",
        "pass",
        f"Domain is approximately {intel.age_days} day(s) old.",
        0,
    )


def check_whois_visibility(intel: DomainIntel) -> UrlCheck:
    """Warn when WHOIS is hidden or lookup failed."""
    if not intel.lookup_ok:
        return UrlCheck(
            "WHOIS visibility",
            "warn",
            "WHOIS data unavailable.",
            12,
        )
    if intel.hidden_or_unavailable:
        return UrlCheck(
            "WHOIS visibility",
            "warn",
            "Registrant details appear hidden or redacted in WHOIS.",
            15,
        )
    return UrlCheck(
        "WHOIS visibility",
        "pass",
        "WHOIS returned visible registration details.",
        0,
    )


def check_shortener(parsed: urlparse) -> UrlCheck:
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host in SHORTENER_HOSTS:
        return UrlCheck(
            "URL shortener",
            "warn",
            f"Host '{host}' is a known link shortener — final destination is hidden.",
            20,
        )
    return UrlCheck(
        "URL shortener",
        "pass",
        "Not a known public URL shortener domain.",
        0,
    )


def scan_url(raw_url: str) -> UrlScanReport | None:
    """
    Run all checks on a user-supplied URL string.
    Returns None when the input cannot be parsed as a URL.
    """
    normalized = normalize_url(raw_url)
    if not normalized:
        return None

    parsed = _parse_url(normalized)
    if parsed is None:
        return None

    url_lower = normalized.lower()
    host = parsed.hostname or ""
    domain = extract_domain(host)
    domain_intel: DomainIntel | None = None

    checks = [
        check_https(parsed),
        check_url_length(normalized),
        check_ip_host(parsed),
        check_keywords(url_lower),
        check_subdomains(parsed),
        check_special_chars(normalized),
        check_shortener(parsed),
    ]

    if domain:
        domain_intel = lookup_domain_intelligence(domain)
        checks.extend(
            [
                check_domain_age(domain_intel),
                check_whois_visibility(domain_intel),
            ]
        )
    else:
        checks.append(
            UrlCheck(
                "Domain intelligence",
                "warn",
                "No domain name to look up (IP address or invalid host). WHOIS skipped.",
                5,
            )
        )

    score = min(100, sum(c.risk_points for c in checks))
    verdict, verdict_key = _verdict_from_score(score)

    # AI Prediction
    ai_verdict = "Unknown"
    ai_verdict_key = "unknown"
    ai_confidence = 0.0

    try:
        import pickle
        import os
        from url_features import extract_url_features
        
        domain_age = 3650.0
        if domain_intel and domain_intel.lookup_ok and domain_intel.age_days is not None:
            domain_age = float(domain_intel.age_days)
            
        features = extract_url_features(normalized, fetch_whois=False, domain_age_override=domain_age)
        
        model_path = os.path.join(os.path.dirname(__file__), "models", "url_phishing_model.pkl")
        if os.path.exists(model_path):
            with open(model_path, "rb") as f:
                model = pickle.load(f)
                
            pred = model.predict([features])[0]
            probs = model.predict_proba([features])[0]
            ai_confidence = float(probs[pred] * 100)
            
            if pred == 0:
                ai_verdict = "Safe"
                ai_verdict_key = "safe"
            elif pred == 1:
                ai_verdict = "Suspicious"
                ai_verdict_key = "suspicious"
            else:
                ai_verdict = "Phishing"
                ai_verdict_key = "phishing"
    except Exception as e:
        print(f"AI prediction failed: {e}")

    return UrlScanReport(
        url=raw_url.strip(),
        normalized_url=normalized,
        host=host,
        domain=domain,
        domain_intel=domain_intel,
        risk_score=score,
        verdict=verdict,
        verdict_key=verdict_key,
        ai_verdict=ai_verdict,
        ai_verdict_key=ai_verdict_key,
        ai_confidence=ai_confidence,
        checks=checks,
    )
