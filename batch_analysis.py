"""
Multi-file batch forensics: hash, magic-byte type check, ExifTool metadata,
ELA score, and hidden appended-data scan — one row per file for the batch UI/PDF.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from ela import compute_ela_score
from exiftool_metadata import extract_metadata
from hidden_data import PNG_SIG, scan_appended_data

# JPEG files normally start with SOI marker FF D8 FF
_JPEG_MAGIC = b"\xff\xd8\xff"


def verify_image_magic_bytes(path: Path) -> bool:
    """
    True if on-disk magic matches the file extension (jpg/jpeg vs png).

    Catches renamed executables or wrong extensions without opening the whole decoder.
    """
    try:
        head = path.read_bytes()[:16]
    except OSError:
        return False
    if len(head) < 3:
        return False
    ext = path.suffix.lower()
    if ext in (".jpg", ".jpeg"):
        return head.startswith(_JPEG_MAGIC)
    if ext == ".png":
        return len(head) >= 8 and head[:8] == PNG_SIG
    return False


def _verdict_and_row_class(
    ela_score: float | None,
    magic_ok: bool,
) -> tuple[str, str]:
    """
    Human verdict + CSS key for table row coloring.

    Row colors: authentic (&lt;30), suspicious (30–60), tampered (&gt;60),
    invalid (bad magic), unknown (ELA failed).
    """
    if not magic_ok:
        return "Invalid / Mislabeled", "invalid"
    if ela_score is None:
        return "Analysis Error", "unknown"
    if ela_score < 30:
        return "Likely Authentic", "authentic"
    if ela_score <= 60:
        return "Suspicious", "suspicious"
    return "Likely Tampered", "tampered"


def analyze_batch_file(path: Path, original_filename: str) -> dict:
    """
    Run all batch checks on one saved file. Returns a JSON-serializable dict.

    Fields match the batch table: filename, md5, file_type_valid, ela_score,
    hidden_data_yes, verdict, row_class, metadata_note.
    """
    try:
        raw = path.read_bytes()
    except OSError as e:
        return {
            "filename": original_filename,
            "md5": "",
            "file_type_valid": False,
            "ela_score": None,
            "hidden_data_yes": False,
            "verdict": f"Read error: {e}",
            "row_class": "invalid",
            "metadata_note": "—",
        }

    md5 = hashlib.md5(raw).hexdigest()
    magic_ok = verify_image_magic_bytes(path)

    # Metadata extraction (same ExifTool path as single-image analysis)
    metadata_rows, metadata_error, _ = extract_metadata(path)
    if metadata_error:
        meta_note = f"ExifTool: {metadata_error[:120]}"
    else:
        meta_note = f"ExifTool: {len(metadata_rows)} tag(s)"

    appended = scan_appended_data(path)
    hidden_yes = bool(appended.suspicious)

    ela_score: float | None = None
    if magic_ok:
        ela_score = compute_ela_score(path)

    verdict, row_class = _verdict_and_row_class(ela_score, magic_ok)

    return {
        "filename": original_filename,
        "md5": md5,
        "file_type_valid": magic_ok,
        "ela_score": round(ela_score, 2) if ela_score is not None else None,
        "hidden_data_yes": hidden_yes,
        "verdict": verdict,
        "row_class": row_class,
        "metadata_note": meta_note,
    }
