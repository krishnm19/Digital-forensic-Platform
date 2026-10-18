"""
Domain intelligence via WHOIS (python-whois).

Educational lookups only; registrars may rate-limit or return incomplete data.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

try:
    import whois
except ImportError:
    whois = None  # type: ignore

# Registrant privacy / redaction phrases in WHOIS text fields
PRIVACY_MARKERS = (
    "privacy",
    "redacted",
    "whoisguard",
    "domains by proxy",
    "contact privacy",
    "withheld",
    "not disclosed",
    "data protected",
    "gdpr",
)

NEW_DOMAIN_DAYS = 30


@dataclass
class DomainIntel:
    """WHOIS summary for the results page."""

    domain: str
    lookup_ok: bool
    hidden_or_unavailable: bool
    warning: str | None
    registration_date: str | None
    expiry_date: str | None
    registrar: str | None
    country: str | None
    age_days: int | None
    is_very_new: bool


def extract_domain(hostname: str) -> str | None:
    """
    Pull a domain name from the URL host (not an IP address).
    Strips leading www. and port.
    """
    if not hostname:
        return None
    host = hostname.lower().split(":")[0].strip(".")
    if host.startswith("www."):
        host = host[4:]
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    if "." not in host:
        return None
    return host


def _first_value(value: Any) -> Any:
    """WHOIS fields are sometimes a list; take the first entry."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _to_datetime(value: Any) -> datetime | None:
    value = _first_value(value)
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d-%b-%Y", "%Y/%m/%d"):
            try:
                dt = datetime.strptime(text[:19], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _format_display_date(value: Any) -> str | None:
    dt = _to_datetime(value)
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%d")


def _text_blob(record: Any) -> str:
    """Combine WHOIS fields into one lowercase string for privacy detection."""
    parts: list[str] = []
    for attr in ("registrar", "org", "name", "email", "address", "city", "state"):
        val = getattr(record, attr, None)
        val = _first_value(val)
        if val:
            parts.append(str(val).lower())
    return " ".join(parts)


def _is_hidden_whois(record: Any, creation: datetime | None) -> bool:
    blob = _text_blob(record)
    if any(marker in blob for marker in PRIVACY_MARKERS):
        return True
    if creation is None:
        return True
    registrar = _first_value(getattr(record, "registrar", None))
    if not registrar or str(registrar).strip().lower() in ("", "n/a", "none"):
        return True
    return False


def _compute_age_days(creation: datetime | None) -> int | None:
    if creation is None:
        return None
    now = datetime.now(timezone.utc)
    delta = now - creation
    return max(0, delta.days)


def lookup_domain_intelligence(domain: str) -> DomainIntel:
    """
    Run WHOIS for domain and return a beginner-friendly summary.
    Never raises — errors become warnings on the report.
    """
    base = DomainIntel(
        domain=domain,
        lookup_ok=False,
        hidden_or_unavailable=True,
        warning=None,
        registration_date=None,
        expiry_date=None,
        registrar=None,
        country=None,
        age_days=None,
        is_very_new=False,
    )

    if whois is None:
        base.warning = (
            "WHOIS library not installed. Run: pip install python-whois"
        )
        return base

    try:
        record = whois.whois(domain)
    except Exception as exc:
        base.warning = f"WHOIS lookup failed: {exc}"
        return base

    if record is None:
        base.warning = "No WHOIS record returned for this domain."
        return base

    creation = _to_datetime(getattr(record, "creation_date", None))
    expiry = _to_datetime(getattr(record, "expiration_date", None))
    registrar = _first_value(getattr(record, "registrar", None))
    country = _first_value(getattr(record, "country", None))

    base.lookup_ok = True
    base.registration_date = _format_display_date(creation)
    base.expiry_date = _format_display_date(expiry)
    base.registrar = str(registrar).strip() if registrar else None
    base.country = str(country).strip() if country else None
    base.age_days = _compute_age_days(creation)
    base.hidden_or_unavailable = _is_hidden_whois(record, creation)

    if base.age_days is not None and base.age_days < NEW_DOMAIN_DAYS:
        base.is_very_new = True

    if base.hidden_or_unavailable:
        base.warning = (
            "WHOIS data appears hidden, redacted, or incomplete. "
            "Phishing domains often use privacy services."
        )
    elif base.is_very_new:
        base.warning = (
            f"Domain is only {base.age_days} day(s) old — newly registered domains "
            f"are often used in short-lived phishing campaigns."
        )

    return base
