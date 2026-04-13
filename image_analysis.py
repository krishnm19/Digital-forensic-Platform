"""
Basic image analysis using Pillow: dimensions, format, and simple heuristics.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PIL import Image, UnidentifiedImageError

# Heuristic thresholds (tunable)
MAX_DIMENSION = 8000
MIN_DIMENSION = 16
EXTREME_ASPECT_RATIO = 20
# Typical photo JPEG is often ~0.05–1.5 bytes per pixel depending on content
JPEG_BPP_HEAVY_COMPRESSION = 0.08
JPEG_BPP_LIGHT_COMPRESSION = 2.5
PNG_BPP_VERY_LARGE = 4.0


@dataclass
class PillowAnalysis:
    width: int
    height: int
    format_label: str
    mode: str
    file_size_label: str
    bytes_per_pixel: float | None
    notes: list[str]
    anomalies: list[str]


def _human_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def analyze_image_file(path: Path) -> tuple[PillowAnalysis | None, str | None]:
    """
    Open the image with Pillow and return (analysis, error).
    If error is not None, analysis is None.
    """
    if not path.is_file():
        return None, "File not found."

    try:
        raw_size = path.stat().st_size
    except OSError as e:
        return None, f"Could not read file: {e}"

    try:
        with Image.open(path) as im:
            im.load()
            width, height = im.size
            fmt = im.format or "Unknown"
            mode = im.mode
    except UnidentifiedImageError:
        return None, "Pillow could not identify this file as a supported image."
    except OSError as e:
        return None, f"Could not open image: {e}"

    format_label = "JPEG" if fmt == "JPEG" else "PNG" if fmt == "PNG" else str(fmt)
    pixels = width * height
    bpp = raw_size / pixels if pixels else None

    notes: list[str] = []
    anomalies: list[str] = []

    ext = path.suffix.lower()
    if ext in (".jpg", ".jpeg") and fmt != "JPEG":
        anomalies.append(
            f"Extension suggests JPEG, but Pillow reports format: {format_label}."
        )
    if ext == ".png" and fmt != "PNG":
        anomalies.append(
            f"Extension suggests PNG, but Pillow reports format: {format_label}."
        )

    if width >= MAX_DIMENSION or height >= MAX_DIMENSION:
        anomalies.append(
            f"Unusually large dimensions (≥ {MAX_DIMENSION} px on one side)."
        )
    if width < MIN_DIMENSION or height < MIN_DIMENSION:
        anomalies.append(
            f"Very small dimensions (one side under {MIN_DIMENSION} px)."
        )

    if width > 0 and height > 0:
        ar = max(width, height) / min(width, height)
        if ar > EXTREME_ASPECT_RATIO:
            anomalies.append(
                "Extreme aspect ratio (very wide or very tall strip)—unusual for typical photos."
            )

    if bpp is not None:
        if fmt == "JPEG":
            if bpp < JPEG_BPP_HEAVY_COMPRESSION:
                anomalies.append(
                    "Low bytes per pixel for JPEG—often indicates strong compression or a flat image."
                )
            elif bpp > JPEG_BPP_LIGHT_COMPRESSION:
                notes.append(
                    "High bytes per pixel for JPEG—likely light compression or noisy detail."
                )
            prog = im.info.get("progressive") or im.info.get("progression")
            if prog:
                notes.append("Progressive JPEG (loads in multiple passes).")
            sub = im.info.get("jpeg_subsampling")
            if sub is not None:
                notes.append(f"JPEG chroma subsampling: {sub}.")
        elif fmt == "PNG":
            if bpp > PNG_BPP_VERY_LARGE:
                anomalies.append(
                    "PNG uses many bytes per pixel—large for a bitmap; check if PNG is intended."
                )
            comp = im.info.get("compression")
            if comp is not None:
                notes.append(f"PNG zlib compression level (from metadata): {comp}.")

    if fmt == "JPEG" and mode not in ("RGB", "L", "CMYK", "YCbCr"):
        notes.append(f"Unusual mode for JPEG: {mode}.")

    analysis = PillowAnalysis(
        width=width,
        height=height,
        format_label=format_label,
        mode=mode,
        file_size_label=_human_size(raw_size),
        bytes_per_pixel=round(bpp, 4) if bpp is not None else None,
        notes=notes,
        anomalies=anomalies,
    )
    return analysis, None
