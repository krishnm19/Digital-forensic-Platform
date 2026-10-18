"""
VirusTotal API v3 integration for URL scanning.

Set your API key in the environment (never commit it):
  VIRUSTOTAL_API_KEY=your_key_here

Free-tier keys are rate-limited; scans may take a few seconds while VT processes the URL.
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

VT_API_BASE = "https://www.virustotal.com/api/v3"
API_KEY_ENV = "VIRUSTOTAL_API_KEY"
POLL_INTERVAL_SEC = 2
POLL_MAX_WAIT_SEC = 30


class VirusTotalError(Exception):
    """Raised when the VirusTotal API returns an error."""


@dataclass
class VirusTotalReport:
    """VirusTotal scan results for the results page."""

    ok: bool
    error: str | None
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    timeout: int
    total_engines: int
    scan_summary: str
    community_reputation: str
    reputation_score: int | None
    threat_verdict: str
    threat_verdict_key: str  # clean | suspicious | malicious | unknown


def _get_api_key() -> str:
    key = os.environ.get(API_KEY_ENV, "").strip()
    if not key:
        raise VirusTotalError(
            f"{API_KEY_ENV} is not set. Add your VirusTotal API key as an environment variable."
        )
    return key


def _api_request(method: str, path: str, form_data: dict | None = None) -> dict:
    """Send one request to VirusTotal and return parsed JSON."""
    api_key = _get_api_key()
    url = f"{VT_API_BASE}{path}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    body = None
    if form_data is not None:
        body = urlencode(form_data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    req = Request(url, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8")
    except HTTPError as exc:
        detail = _read_error_body(exc)
        if exc.code == 401:
            raise VirusTotalError("Invalid VirusTotal API key (401 Unauthorized).") from exc
        if exc.code == 429:
            raise VirusTotalError(
                "VirusTotal rate limit reached (429). Wait a moment and try again."
            ) from exc
        raise VirusTotalError(f"VirusTotal HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise VirusTotalError(f"Network error contacting VirusTotal: {exc.reason}") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise VirusTotalError("Invalid JSON response from VirusTotal.") from exc


def _read_error_body(exc: HTTPError) -> str:
    try:
        payload = json.loads(exc.read().decode("utf-8"))
        err = payload.get("error", {})
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
    except (json.JSONDecodeError, OSError):
        pass
    return exc.reason or "Unknown error"


def _url_id_for_api(url: str) -> str:
    """VirusTotal URL identifier (url-safe base64 without padding)."""
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.strip("=")


def _submit_url_scan(url: str) -> str:
    """POST URL for scanning; return analysis id."""
    payload = _api_request("POST", "/urls", form_data={"url": url})
    data = payload.get("data") or {}
    analysis_id = data.get("id")
    if not analysis_id:
        raise VirusTotalError("VirusTotal did not return an analysis id.")
    return str(analysis_id)


def _wait_for_analysis(analysis_id: str) -> dict:
    """Poll until analysis status is completed or timeout."""
    deadline = time.time() + POLL_MAX_WAIT_SEC
    while time.time() < deadline:
        payload = _api_request("GET", f"/analyses/{analysis_id}")
        attrs = (payload.get("data") or {}).get("attributes") or {}
        status = attrs.get("status")
        if status == "completed":
            return attrs
        if status == "failed":
            raise VirusTotalError("VirusTotal analysis failed for this URL.")
        time.sleep(POLL_INTERVAL_SEC)
    raise VirusTotalError(
        f"VirusTotal scan timed out after {POLL_MAX_WAIT_SEC} seconds. Try again later."
    )


def _fetch_url_reputation(url: str) -> tuple[str, int | None]:
    """
    Optional: read community votes and reputation from the URL object.
    Returns (human-readable reputation, numeric reputation score).
    """
    url_id = _url_id_for_api(url)
    try:
        payload = _api_request("GET", f"/urls/{url_id}")
    except VirusTotalError:
        return "Community data not available yet.", None

    attrs = (payload.get("data") or {}).get("attributes") or {}
    votes = attrs.get("total_votes") or {}
    harmless_v = int(votes.get("harmless") or 0)
    malicious_v = int(votes.get("malicious") or 0)
    reputation = attrs.get("reputation")
    rep_score: int | None = None
    if reputation is not None:
        try:
            rep_score = int(reputation)
        except (TypeError, ValueError):
            rep_score = None

    if harmless_v == 0 and malicious_v == 0:
        text = "No community votes recorded."
    else:
        text = (
            f"Community votes: {harmless_v} harmless, {malicious_v} malicious"
        )
        if rep_score is not None:
            text += f" · Reputation score: {rep_score}"
    return text, rep_score


def _stats_from_analysis(attrs: dict) -> dict[str, int]:
    stats = attrs.get("stats") or {}
    return {
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "harmless": int(stats.get("harmless") or 0),
        "undetected": int(stats.get("undetected") or 0),
        "timeout": int(stats.get("timeout") or 0),
    }


def _build_scan_summary(stats: dict[str, int]) -> str:
    total = sum(stats.values())
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    if total == 0:
        return "No engine results returned."
    return (
        f"{total} security vendors scanned this URL: "
        f"{malicious} flagged malicious, {suspicious} suspicious, "
        f"{stats['harmless']} harmless, {stats['undetected']} undetected."
    )


def _threat_verdict_from_stats(malicious: int, suspicious: int) -> tuple[str, str]:
    if malicious >= 2:
        return "Malicious", "malicious"
    if malicious >= 1:
        return "Likely Malicious", "malicious"
    if suspicious >= 2:
        return "Suspicious", "suspicious"
    if suspicious == 1:
        return "Low Suspicion", "suspicious"
    return "Clean", "clean"


def _empty_report(error: str) -> VirusTotalReport:
    return VirusTotalReport(
        ok=False,
        error=error,
        malicious=0,
        suspicious=0,
        harmless=0,
        undetected=0,
        timeout=0,
        total_engines=0,
        scan_summary="Scan not completed.",
        community_reputation="—",
        reputation_score=None,
        threat_verdict="Unknown",
        threat_verdict_key="unknown",
    )


def scan_url_virustotal(url: str) -> VirusTotalReport:
    """
    Submit URL to VirusTotal, wait for analysis, and return a structured report.
    Never raises — errors are stored on the report.
    """
    try:
        analysis_id = _submit_url_scan(url)
        attrs = _wait_for_analysis(analysis_id)
        stats = _stats_from_analysis(attrs)
        community, rep_score = _fetch_url_reputation(url)
        verdict, verdict_key = _threat_verdict_from_stats(
            stats["malicious"], stats["suspicious"]
        )
        total = sum(stats.values())
        return VirusTotalReport(
            ok=True,
            error=None,
            malicious=stats["malicious"],
            suspicious=stats["suspicious"],
            harmless=stats["harmless"],
            undetected=stats["undetected"],
            timeout=stats["timeout"],
            total_engines=total,
            scan_summary=_build_scan_summary(stats),
            community_reputation=community,
            reputation_score=rep_score,
            threat_verdict=verdict,
            threat_verdict_key=verdict_key,
        )
    except VirusTotalError as exc:
        return _empty_report(str(exc))
    except Exception as exc:
        return _empty_report(f"Unexpected VirusTotal error: {exc}")
