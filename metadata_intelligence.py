"""
Heuristic "metadata intelligence" on top of raw ExifTool tags.

Uses the same JSON dict ExifTool returns (see extract_metadata raw_tags).
Beginner-friendly: pattern-matching on tag names/values, not a full EXIF parser.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# Known editing suites — value substring -> label for the user
_SOFTWARE_MARKERS: tuple[tuple[str, str], ...] = (
    ("photoshop", "Adobe Photoshop"),
    ("adobe photoshop", "Adobe Photoshop"),
    ("lightroom", "Adobe Lightroom"),
    ("gimp", "GIMP"),
    ("affinity photo", "Affinity Photo"),
    ("capture one", "Capture One"),
    ("darktable", "darktable"),
    ("pixelmator", "Pixelmator"),
    ("paint.net", "Paint.NET"),
    ("inkscape", "Inkscape"),
    ("canva", "Canva"),
)


@dataclass
class IntelBadge:
    """One row in the Metadata Intelligence panel (color = level)."""

    level: str  # "normal" | "suspicious" | "high"
    text: str


@dataclass
class MetadataIntelligenceResult:
    """Everything the template needs for the Metadata Intelligence section."""

    badges: list[IntelBadge] = field(default_factory=list)
    # Optional extra lines (device summary, GPS) — also echoed as badges when set
    device_line: str | None = None
    gps_coordinates_text: str | None = None
    maps_url: str | None = None
    note: str | None = None  # Shown when ExifTool missing or no raw tags


def _to_float(v: object) -> float | None:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return None
    return None


def _parse_exif_datetime(val: object) -> datetime | None:
    """Parse common ExifTool date/time string formats."""
    if val is None:
        return None
    s = str(val).strip()
    if not s or s in ("0000:00:00 00:00:00", "0000:00:00"):
        return None
    for fmt in (
        "%Y:%m:%d %H:%M:%S",
        "%Y:%m:%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y:%m:%d",
    ):
        try:
            return datetime.strptime(s[:26].replace("Z", ""), fmt)
        except ValueError:
            continue
    return None


def _iter_tag_text(tags: dict[str, object]) -> list[tuple[str, str]]:
    """Flatten (key, str(value)) for searching."""
    out: list[tuple[str, str]] = []
    for k, v in tags.items():
        if v is None:
            continue
        out.append((k, str(v)))
    return out


def _software_field_keys(k: str) -> bool:
    kl = k.lower()
    return any(
        x in kl
        for x in (
            "software",
            "creatortool",
            "creator tool",
            "processingsoftware",
            "processing software",
        )
    )


def _detect_editing_software(tags: dict[str, object]) -> str | None:
    """
    Prefer tags like Software / CreatorTool / ProcessingSoftware, then fall back
    to scanning other values if those fields mention an editor.
    """
    priority_blob = ""
    for k, v in _iter_tag_text(tags):
        if _software_field_keys(k):
            priority_blob += " " + v.lower()
    for needle, label in _SOFTWARE_MARKERS:
        if needle in priority_blob:
            return label
    # Secondary: any tag value (some cameras only set a generic Software string)
    rest = ""
    for k, v in _iter_tag_text(tags):
        if not _software_field_keys(k):
            rest += " " + v.lower()
    for needle, label in _SOFTWARE_MARKERS:
        if needle in rest:
            return label
    return None


def _key_hints_exif_capture_time(k: str) -> bool:
    """EXIF-style photo time (not filesystem File*Date)."""
    kl = k.lower()
    if "file" in kl and "date" in kl:
        return False
    return any(
        x in kl
        for x in (
            "datetimeoriginal",
            "date/time original",
            "digitized",
            "createdate",
            "modifydate",
        )
    )


def _has_meaningful_exif_datetime(tags: dict[str, object]) -> bool:
    for k, v in tags.items():
        if _key_hints_exif_capture_time(k) and _parse_exif_datetime(v):
            return True
    return False


def _has_gps_coordinates(tags: dict[str, object]) -> bool:
    return _extract_lat_lng(tags) is not None


def _has_camera_model(tags: dict[str, object]) -> bool:
    for k, v in tags.items():
        kl = k.lower()
        if kl.endswith(" model") or kl.endswith(":model"):
            if str(v).strip():
                return True
    return False


def _get_make_model_lens(tags: dict[str, object]) -> tuple[str | None, str | None, str | None]:
    make = model = lens = None
    for k, v in tags.items():
        kl = k.lower()
        s = str(v).strip() if v is not None else ""
        if not s:
            continue
        if kl.endswith("] make") or kl.endswith(":make"):
            if "lens" not in kl:
                make = s
        elif kl.endswith("] model") or kl.endswith(":model"):
            if "lens" not in kl:
                model = s
        elif "lensmodel" in kl.replace(" ", "") or kl.endswith("] lens"):
            lens = s
    return make, model, lens


def _extract_lat_lng(tags: dict[str, object]) -> tuple[float, float] | None:
    """
    Prefer numeric Composite / EXIF GPS latitude & longitude from ExifTool -json -n.
    """
    lat = lng = None
    for k, v in tags.items():
        kl = k.lower()
        if "gpslatitude" in kl and "ref" not in kl:
            lat = _to_float(v)
        if "gpslongitude" in kl and "ref" not in kl:
            lng = _to_float(v)
    if lat is not None and lng is not None:
        return (lat, lng)

    # Some files expose a single composite string (hard to parse — skip if no decimals)
    for k, v in tags.items():
        if "gpsposition" in k.lower() and isinstance(v, str):
            m = re.search(r"([-+]?\d+\.?\d*)\s*[°,]?\s*([-+]?\d+\.?\d*)", v)
            if m:
                try:
                    return (float(m.group(1)), float(m.group(2)))
                except ValueError:
                    pass
    return None


def _get_tag_datetime(tags: dict[str, object], predicate) -> datetime | None:
    for k, v in tags.items():
        if predicate(k):
            dt = _parse_exif_datetime(v)
            if dt:
                return dt
    return None


def analyze_metadata_intelligence(
    file_path: Path,
    raw_tags: dict[str, object] | None,
    metadata_error: str | None,
    is_jpeg_by_extension: bool,
) -> MetadataIntelligenceResult:
    """
    Run all intelligence checks. raw_tags comes from ExifTool JSON (see extract_metadata).
    is_jpeg_by_extension: True if .jpg / .jpeg — used for "device stripped" rule on JPEGs.
    """
    out = MetadataIntelligenceResult()

    if metadata_error or raw_tags is None:
        out.note = (
            "Metadata intelligence needs ExifTool output. "
            + (metadata_error or "No tag data available.")
        )
        return out

    if len(raw_tags) == 0:
        out.badges.append(IntelBadge("suspicious", "⚠️ No ExifTool tags returned for this file."))
        return out

    badges: list[IntelBadge] = out.badges

    # --- 1) Editing software ---
    editor = _detect_editing_software(raw_tags)
    if editor:
        badges.append(
            IntelBadge("suspicious", f"⚠️ Edited with {editor} (detected in metadata).")
        )
    else:
        badges.append(
            IntelBadge(
                "normal",
                "No known editing suite detected in Software / Creator / Processing fields.",
            )
        )

    # --- 2) Stripped metadata (GPS + datetime + camera all missing) ---
    has_gps = _has_gps_coordinates(raw_tags)
    has_dt = _has_meaningful_exif_datetime(raw_tags)
    has_cam = _has_camera_model(raw_tags)
    if not has_gps and not has_dt and not has_cam:
        badges.append(
            IntelBadge(
                "suspicious",
                "⚠️ Metadata stripped — suspicious (no GPS, no camera date, no camera model).",
            )
        )
    else:
        badges.append(
            IntelBadge(
                "normal",
                "Core fields present: at least one of GPS / capture time / camera model.",
            )
        )

    # --- 3) Timestamp anomalies ---
    # File* dates from ExifTool (reflect file on disk when ExifTool read them)
    def is_file_modify(k: str) -> bool:
        return "filemodifydate" in k.lower()

    def is_file_create(k: str) -> bool:
        return "filecreatedate" in k.lower()

    dt_mod_meta = _get_tag_datetime(raw_tags, is_file_modify)
    dt_create_meta = _get_tag_datetime(raw_tags, is_file_create)

    if dt_mod_meta and dt_create_meta and dt_mod_meta < dt_create_meta:
        badges.append(
            IntelBadge(
                "high",
                "⚠️ Timestamp manipulation suspected: file modify time earlier than create time.",
            )
        )
    else:
        badges.append(
            IntelBadge("normal", "File create/modify times from metadata look consistent.")
        )

    # EXIF capture time vs file dates / OS mtime (same day = OK)
    exif_time = _get_tag_datetime(raw_tags, _key_hints_exif_capture_time)

    ts_mismatch = False
    if exif_time and dt_mod_meta:
        if abs((exif_time - dt_mod_meta).total_seconds()) > 86400:
            ts_mismatch = True
    try:
        fs_mtime = datetime.fromtimestamp(file_path.stat().st_mtime)
        if exif_time and abs((exif_time - fs_mtime).total_seconds()) > 86400:
            ts_mismatch = True
    except OSError:
        pass

    if ts_mismatch:
        badges.append(
            IntelBadge(
                "suspicious",
                "⚠️ Timestamp anomaly: EXIF photo date differs from file/OS times by more than 1 day.",
            )
        )
    else:
        badges.append(
            IntelBadge(
                "normal",
                "EXIF capture time matches file timestamps within 1 day (or not enough data to compare).",
            )
        )

    # --- 4) GPS ---
    coords = _extract_lat_lng(raw_tags)
    if coords:
        lat, lng = coords
        out.gps_coordinates_text = f"{lat:.6f}, {lng:.6f}"
        out.maps_url = f"https://www.google.com/maps?q={lat},{lng}"
        # Coordinates + map link shown separately in the template; keep one short badge
        badges.append(IntelBadge("normal", "GPS position embedded (coordinates listed above)."))
    else:
        badges.append(IntelBadge("normal", "No embedded GPS coordinates parsed from metadata."))

    # --- 5) Device fingerprint ---
    make, model, lens = _get_make_model_lens(raw_tags)
    parts = []
    if make:
        parts.append(f"Make: {make}")
    if model:
        parts.append(f"Model: {model}")
    if lens:
        parts.append(f"Lens: {lens}")
    if parts:
        out.device_line = " · ".join(parts)
        badges.append(
            IntelBadge("normal", "Camera / lens metadata present (details in device line above).")
        )
    elif is_jpeg_by_extension:
        badges.append(
            IntelBadge(
                "suspicious",
                "⚠️ Device info stripped — no camera make/model in JPEG metadata.",
            )
        )
    else:
        badges.append(
            IntelBadge(
                "normal",
                "No camera make/model (common for PNG/screenshots).",
            )
        )

    return out
