"""
QR code decoding from image files (OpenCV QRCodeDetector).

Extracts hidden URLs from QR payloads and normalizes them for the URL Scanner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from url_scanner import normalize_url

# http(s) URL inside arbitrary QR text
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
# domain.tld/path without scheme
_BARE_DOMAIN = re.compile(
    r"^(?:www\.)?[a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}(?:/[^\s]*)?$"
)


@dataclass
class QrDecodeResult:
    """Result of reading a QR code from an image."""

    ok: bool
    payload: str | None
    extracted_url: str | None
    error: str | None


def extract_url_from_payload(payload: str) -> str | None:
    """
    Find a web URL in raw QR content.
    Supports full URLs, www. links, and bare domains.
    """
    text = payload.strip()
    if not text:
        return None

    match = _URL_IN_TEXT.search(text)
    if match:
        return match.group(0).rstrip(".,;)]")

    upper = text.upper()
    if upper.startswith("URL:"):
        text = text[4:].strip()
        match = _URL_IN_TEXT.search(text)
        if match:
            return match.group(0).rstrip(".,;)]")
        if text.startswith("www.") or _BARE_DOMAIN.match(text):
            return normalize_url(text)

    if text.startswith("www.") or _BARE_DOMAIN.match(text):
        return normalize_url(text)

    return None


def _decode_with_detector(detector, image) -> str | None:
    """Try single QR decode; return payload string or None."""
    data, _, _ = detector.detectAndDecode(image)
    if data and str(data).strip():
        return str(data).strip()

    retval, decoded_list, _, _ = detector.detectAndDecodeMulti(image)
    if retval and decoded_list is not None:
        for item in decoded_list:
            if item and str(item).strip():
                return str(item).strip()
    return None


def decode_qr_from_image(image_path: Path) -> QrDecodeResult:
    """
    Read image_path and decode the first QR code found.
    Never raises — errors are returned on the result object.
    """
    empty = QrDecodeResult(ok=False, payload=None, extracted_url=None, error=None)

    if not image_path.is_file():
        empty.error = "Image file not found."
        return empty

    try:
        import cv2
    except ImportError:
        empty.error = "OpenCV is not installed (pip install opencv-python)."
        return empty

    image = cv2.imread(str(image_path))
    if image is None:
        empty.error = "Could not read image. Use JPG or PNG."
        return empty

    detector = cv2.QRCodeDetector()
    payload = _decode_with_detector(detector, image)

    if not payload:
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        payload = _decode_with_detector(detector, gray)

    if not payload:
        empty.error = "No QR code detected in this image. Try a clearer, larger photo."
        return empty

    url = extract_url_from_payload(payload)
    if not url:
        return QrDecodeResult(
            ok=True,
            payload=payload,
            extracted_url=None,
            error=(
                "QR code found, but it does not contain a web URL "
                "(e.g. Wi‑Fi or contact cards are not supported)."
            ),
        )

    return QrDecodeResult(
        ok=True,
        payload=payload,
        extracted_url=url,
        error=None,
    )
