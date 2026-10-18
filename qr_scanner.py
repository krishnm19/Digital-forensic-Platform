"""
QR scan workflow: decode image → run URL Scanner on extracted link.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from qr_decoder import QrDecodeResult, decode_qr_from_image
from url_scanner import UrlScanReport, scan_url


@dataclass
class QrScanOutcome:
    """Full QR upload result for the results template."""

    decode: QrDecodeResult
    url_report: UrlScanReport | None
    url_scan_error: str | None
    image_filename: str


def analyze_qr_image(image_path: Path, image_filename: str) -> QrScanOutcome:
    """
    Decode QR from image_path and pass any URL to scan_url().
    """
    decode = decode_qr_from_image(image_path)
    url_report: UrlScanReport | None = None
    url_scan_error: str | None = None

    if decode.extracted_url:
        url_report = scan_url(decode.extracted_url)
        if url_report is None:
            url_scan_error = "Extracted URL could not be parsed for analysis."

    return QrScanOutcome(
        decode=decode,
        url_report=url_report,
        url_scan_error=url_scan_error,
        image_filename=image_filename,
    )
