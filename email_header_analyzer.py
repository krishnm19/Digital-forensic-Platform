"""
Email header analyzer — parse raw headers and assess phishing indicators.

Educational heuristics only; not a substitute for full mail gateway logs or DMARC alignment.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.utils import parseaddr

# IPv4 in brackets or after "from"
_IP_BRACKET = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
_IP_AFTER_FROM = re.compile(
    r"\bfrom\s+[^\s(]+\s*\((?:[^)]*,\s*)?(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
_EMAIL_DOMAIN = re.compile(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")
_SPF_RESULT = re.compile(
    r"\b(spf=(pass|fail|softfail|neutral|none|temperror|permerror)|"
    r"Received-SPF:\s*(pass|fail|SoftFail|neutral|none))",
    re.IGNORECASE,
)
_DKIM_RESULT = re.compile(
    r"\bdkim=(pass|fail|none|neutral|temperror|permerror)\b",
    re.IGNORECASE,
)
_AUTH_SPF = re.compile(r"\bspf=([a-z]+)", re.IGNORECASE)
_AUTH_DKIM = re.compile(r"\bdkim=([a-z]+)", re.IGNORECASE)


@dataclass
class EmailFinding:
    """One forensic finding for the report."""

    title: str
    status: str  # pass | warn | fail | info
    detail: str
    risk_points: int


@dataclass
class EmailHeaderReport:
    """Full analysis passed to the results template."""

    sender_ip: str | None
    return_path: str | None
    from_address: str | None
    reply_to: str | None
    spf_result: str | None
    dkim_result: str | None
    received_path: list[str]
    risk_score: int
    risk_level: str  # Low | Medium | High
    risk_level_key: str  # low | medium | high
    phishing_verdict: str
    phishing_verdict_key: str  # low | moderate | high
    findings: list[EmailFinding] = field(default_factory=list)


def _unfold_headers(raw: str) -> str:
    """Join continuation lines (RFC 5322 folding)."""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    unfolded: list[str] = []
    for line in lines:
        if line.startswith((" ", "\t")) and unfolded:
            unfolded[-1] = unfolded[-1] + " " + line.strip()
        else:
            unfolded.append(line)
    return "\n".join(unfolded)


def _parse_header_fields(text: str) -> dict[str, list[str]]:
    """Return header name (lower) -> list of values (duplicates allowed)."""
    unfolded = _unfold_headers(text)
    fields: dict[str, list[str]] = {}
    for line in unfolded.split("\n"):
        if not line.strip():
            continue
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        key = name.strip().lower()
        val = value.strip()
        fields.setdefault(key, []).append(val)
    return fields


def _first(fields: dict[str, list[str]], key: str) -> str | None:
    vals = fields.get(key)
    if vals:
        return vals[0]
    return None


def _extract_domain_from_email(addr: str | None) -> str | None:
    if not addr:
        return None
    _, email = parseaddr(addr)
    if not email or "@" not in email:
        m = _EMAIL_DOMAIN.search(addr)
        return m.group(1).lower() if m else None
    return email.split("@", 1)[1].lower()


def _extract_sender_ip(received_lines: list[str]) -> str | None:
    """
    Origin IP is usually in the last Received header (first hop from sender).
    """
    if not received_lines:
        return None
    for line in reversed(received_lines):
        m = _IP_BRACKET.search(line)
        if m:
            return m.group(1)
        m = _IP_AFTER_FROM.search(line)
        if m:
            return m.group(1)
    return None


def _extract_spf(fields: dict[str, list[str]]) -> str | None:
    for key in ("authentication-results", "arc-authentication-results"):
        for val in fields.get(key, []):
            m = _AUTH_SPF.search(val)
            if m:
                return m.group(1).lower()
    for val in fields.get("received-spf", []):
        m = re.search(
            r"\b(pass|fail|softfail|neutral|none|temperror|permerror)\b",
            val,
            re.IGNORECASE,
        )
        if m:
            return m.group(1).lower()
    blob = "\n".join(
        fields.get("authentication-results", [])
        + fields.get("received-spf", [])
    )
    m = _SPF_RESULT.search(blob)
    if m:
        return (m.group(2) or m.group(3) or "").lower()
    return None


def _extract_dkim(fields: dict[str, list[str]]) -> str | None:
    for key in ("authentication-results", "arc-authentication-results"):
        for val in fields.get(key, []):
            m = _AUTH_DKIM.search(val)
            if m:
                return m.group(1).lower()
    blob = "\n".join(fields.get("authentication-results", []))
    m = _DKIM_RESULT.search(blob)
    if m:
        return m.group(1).lower()
    if fields.get("dkim-signature"):
        return "present (not verified in headers)"
    return None


def _domains_differ(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return a.lower() != b.lower()


def _check_spf(spf: str | None) -> EmailFinding:
    if spf is None:
        return EmailFinding(
            "SPF",
            "warn",
            "No SPF result found in headers (Authentication-Results or Received-SPF).",
            12,
        )
    if spf == "pass":
        return EmailFinding("SPF", "pass", f"SPF result: {spf.upper()}.", 0)
    if spf in ("fail", "permerror"):
        return EmailFinding(
            "SPF",
            "fail",
            f"SPF result: {spf.upper()} — sender may not be authorized for this domain.",
            30,
        )
    if spf in ("softfail", "temperror"):
        return EmailFinding(
            "SPF",
            "warn",
            f"SPF result: {spf.upper()} — weak or inconclusive authorization.",
            18,
        )
    return EmailFinding(
        "SPF",
        "warn",
        f"SPF result: {spf.upper()}.",
        10,
    )


def _check_dkim(dkim: str | None) -> EmailFinding:
    if dkim is None:
        return EmailFinding(
            "DKIM",
            "warn",
            "No DKIM verification result found in Authentication-Results.",
            12,
        )
    if "present" in dkim:
        return EmailFinding(
            "DKIM",
            "warn",
            "DKIM-Signature present but no dkim= result in Authentication-Results.",
            10,
        )
    if dkim == "pass":
        return EmailFinding("DKIM", "pass", f"DKIM result: {dkim.upper()}.", 0)
    if dkim == "fail":
        return EmailFinding(
            "DKIM",
            "fail",
            f"DKIM result: {dkim.upper()} — message integrity / domain signing failed.",
            28,
        )
    return EmailFinding(
        "DKIM",
        "warn",
        f"DKIM result: {dkim.upper()}.",
        12,
    )


def _check_spoofing(
    from_domain: str | None,
    return_path_domain: str | None,
    reply_domain: str | None,
    spf: str | None,
) -> EmailFinding:
    issues: list[str] = []
    if _domains_differ(from_domain, return_path_domain):
        issues.append(
            f"From domain ({from_domain}) differs from Return-Path ({return_path_domain})"
        )
    if reply_domain and _domains_differ(from_domain, reply_domain):
        issues.append(
            f"Reply-To domain ({reply_domain}) differs from From ({from_domain})"
        )
    if spf in ("fail", "softfail") and from_domain:
        issues.append("SPF did not pass for the visible From domain")

    if not issues:
        return EmailFinding(
            "Sender alignment",
            "pass",
            "From, Return-Path, and Reply-To domains appear consistent.",
            0,
        )
    return EmailFinding(
        "Sender alignment (possible spoofing)",
        "fail",
        "; ".join(issues) + ".",
        28,
    )


def _check_received_path(received_lines: list[str]) -> EmailFinding:
    hop_count = len(received_lines)
    if hop_count == 0:
        return EmailFinding(
            "Received path",
            "warn",
            "No Received headers found — cannot trace mail route.",
            15,
        )

    private_hops = 0
    for line in received_lines:
        if re.search(r"\[10\.|\[192\.168\.|\[172\.(1[6-9]|2\d|3[01])\.", line):
            private_hops += 1

    suspicious: list[str] = []
    if hop_count >= 8:
        suspicious.append(f"unusually long chain ({hop_count} hops)")
    if hop_count >= 5:
        suspicious.append("many intermediate relays")
    if private_hops >= 3 and hop_count >= 4:
        suspicious.append("multiple private-network hops in path")

    # First header line = last delivery hop; last line = origin — flag if no IP anywhere
    has_any_ip = any(_IP_BRACKET.search(line) for line in received_lines)
    if not has_any_ip:
        suspicious.append("no IP addresses recorded in Received headers")

    if not suspicious:
        return EmailFinding(
            "Received path",
            "pass",
            f"{hop_count} hop(s) in delivery path; routing looks typical.",
            0,
        )
    return EmailFinding(
        "Received path",
        "warn",
        f"Suspicious routing: {', '.join(suspicious)}.",
        min(22, 8 + len(suspicious) * 5),
    )


def _risk_level_from_score(score: int) -> tuple[str, str]:
    if score < 25:
        return "Low", "low"
    if score < 55:
        return "Medium", "medium"
    return "High", "high"


def _phishing_verdict_from_score(score: int) -> tuple[str, str]:
    if score < 25:
        return "Low phishing likelihood", "low"
    if score < 55:
        return "Moderate phishing likelihood", "moderate"
    return "High phishing likelihood", "high"


def analyze_email_headers(raw_headers: str) -> EmailHeaderReport | None:
    """
    Parse raw email headers and produce a forensic report.
    Returns None if input is empty.
    """
    text = raw_headers.strip()
    if not text:
        return None

    fields = _parse_header_fields(text)
    received_lines = fields.get("received", [])
    return_path = _first(fields, "return-path")
    from_hdr = _first(fields, "from")
    reply_to = _first(fields, "reply-to")

    spf = _extract_spf(fields)
    dkim = _extract_dkim(fields)
    sender_ip = _extract_sender_ip(received_lines)

    from_domain = _extract_domain_from_email(from_hdr)
    return_path_domain = _extract_domain_from_email(return_path)
    reply_domain = _extract_domain_from_email(reply_to)

    findings = [
        _check_spf(spf),
        _check_dkim(dkim),
        _check_spoofing(from_domain, return_path_domain, reply_domain, spf),
        _check_received_path(received_lines),
    ]

    score = min(100, sum(f.risk_points for f in findings))
    risk_level, risk_key = _risk_level_from_score(score)
    phishing, phishing_key = _phishing_verdict_from_score(score)

    return EmailHeaderReport(
        sender_ip=sender_ip,
        return_path=return_path,
        from_address=from_hdr,
        reply_to=reply_to,
        spf_result=spf,
        dkim_result=dkim,
        received_path=received_lines,
        risk_score=score,
        risk_level=risk_level,
        risk_level_key=risk_key,
        phishing_verdict=phishing,
        phishing_verdict_key=phishing_key,
        findings=findings,
    )
