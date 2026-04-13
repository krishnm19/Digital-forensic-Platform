"""
Compare two image files: cryptographic hashes, Pillow pixel difference, numpy similarity.

Uses only hashlib, Pillow, and numpy (no extra dependencies).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, ImageEnhance


def file_hashes(file_path: Path) -> tuple[str, str]:
    """Return (MD5 hex, SHA256 hex) for the raw file bytes on disk."""
    data = file_path.read_bytes()
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    return md5, sha256


def _pair_rgb_same_size(im1: Image.Image, im2: Image.Image) -> tuple[Image.Image, Image.Image]:
    """
    Convert to RGB and resize both to the same dimensions for fair comparison.

    We thumbnail each to max 800px, then match to the smaller width/height so
    ImageChops.difference() is valid.
    """
    im1 = im1.convert("RGB")
    im2 = im2.convert("RGB")
    im1.thumbnail((800, 800), Image.Resampling.LANCZOS)
    im2.thumbnail((800, 800), Image.Resampling.LANCZOS)
    w = min(im1.width, im2.width)
    h = min(im1.height, im2.height)
    im1 = im1.resize((w, h), Image.Resampling.LANCZOS)
    im2 = im2.resize((w, h), Image.Resampling.LANCZOS)
    return im1, im2


def _similarity_percent(im1: Image.Image, im2: Image.Image) -> float:
    """
    Percent similarity: 100 = identical pixels (after resize), 0 = very different.

    Uses mean absolute error across RGB vs max possible (255), scaled to 0–100.
    """
    a = np.asarray(im1, dtype=np.float64)
    b = np.asarray(im2, dtype=np.float64)
    mae = float(np.mean(np.abs(a - b)))
    # mae in [0, 255]; map to similarity
    sim = 100.0 * (1.0 - mae / 255.0)
    return max(0.0, min(100.0, sim))


def _verdict_text(similarity: float) -> tuple[str, str]:
    """
    Return (human verdict, css key: identical | minor | significant).

    Thresholds match the spec: 100 identical, 70–99 minor, &lt;70 significant.
    We treat ≥99.5 as identical because floats rarely hit exactly 100 after resize.
    """
    if similarity >= 99.5:
        return "Images are Identical", "identical"
    if similarity >= 70.0:
        return "Minor Differences Found — Possible Edit", "minor"
    return "Significantly Different Images", "significant"


def build_difference_visual(im1: Image.Image, im2: Image.Image) -> Image.Image:
    """
    Pixel-wise absolute difference, then brighten so changes are easy to see.
    """
    diff = ImageChops.difference(im1, im2)
    # Boost dark differences (changed areas light up)
    diff = diff.point(lambda p: min(255, int(p * 5)))
    diff = ImageEnhance.Contrast(diff).enhance(1.4)
    return diff


def run_comparison(
    path_a: Path,
    path_b: Path,
    diff_output: Path,
) -> dict:
    """
    Run full comparison. Saves the difference PNG to diff_output.

    Returns a dict for the template: hashes, match flags, similarity, verdict, paths ok.
    """
    md5_a, sha256_a = file_hashes(path_a)
    md5_b, sha256_b = file_hashes(path_b)

    hashes_identical = md5_a == md5_b and sha256_a == sha256_b

    with Image.open(path_a) as ia, Image.open(path_b) as ib:
        pa, pb = _pair_rgb_same_size(ia.copy(), ib.copy())
        similarity = _similarity_percent(pa, pb)
        verdict, verdict_key = _verdict_text(similarity)
        diff_img = build_difference_visual(pa, pb)
        diff_output.parent.mkdir(parents=True, exist_ok=True)
        diff_img.save(diff_output, format="PNG")

    return {
        "md5_a": md5_a,
        "sha256_a": sha256_a,
        "md5_b": md5_b,
        "sha256_b": sha256_b,
        "hashes_identical": hashes_identical,
        "similarity_percent": round(similarity, 2),
        "similarity_bar": int(round(similarity)),
        "verdict": verdict,
        "verdict_key": verdict_key,
        "diff_saved": True,
    }
