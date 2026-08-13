"""
Error Level Analysis (ELA) — visualize JPEG recompression differences.

How ELA helps detect tampering (short):
  JPEG saves discard detail in a predictable way. When you save the whole image at one
  quality, every region “expects” similar compression error. If someone pasted in a
  region from another source (already compressed differently) or edited part of the
  image, that region often recompresses differently. ELA highlights those differences:
  spliced or heavily retouched areas can stand out as brighter or darker patches than
  the rest of the picture. It is a clue, not proof — false positives happen on
  uniform areas or certain exports.

Implementation: re-save the (RGB) image at a fixed JPEG quality, compare pixel-wise
to the resized original, amplify the difference, and save as a PNG for display.
"""

from __future__ import annotations

from io import BytesIO
from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, UnidentifiedImageError

# Recompression quality used for the round-trip (common choices: 90–95)
ELA_JPEG_QUALITY = 92
# Brighten the difference map so it is visible in the browser
ELA_AMPLIFY = 18
# Avoid huge RAM use on very large uploads
MAX_ELA_SIDE = 2048
# Maps mean absolute ELA difference (0–255) to a 0–100 tampering proxy for batch tables
_ELA_SCORE_SCALE = 320.0


def _to_rgb_flat(im: Image.Image) -> Image.Image:
    """Flatten alpha onto white, then RGB, for fair JPEG comparison."""
    if im.mode in ("RGBA", "LA"):
        base = Image.new("RGB", im.size, (255, 255, 255))
        if im.mode == "RGBA":
            base.paste(im, mask=im.split()[3])
        else:
            base.paste(im, mask=im.split()[1])
        return base
    if im.mode == "P":
        im = im.convert("RGBA")
        return _to_rgb_flat(im)
    return im.convert("RGB")


def _resize_if_huge(im: Image.Image) -> Image.Image:
    w, h = im.size
    m = max(w, h)
    if m <= MAX_ELA_SIDE:
        return im
    scale = MAX_ELA_SIDE / m
    new_size = (max(1, int(w * scale)), max(1, int(h * scale)))
    return im.resize(new_size, Image.Resampling.LANCZOS)


def _amplify(diff: Image.Image, factor: int = ELA_AMPLIFY) -> Image.Image:
    """Scale difference channels; clamp to 0–255."""
    r, g, b = diff.split()
    r = r.point(lambda p: min(255, p * factor))
    g = g.point(lambda p: min(255, p * factor))
    b = b.point(lambda p: min(255, p * factor))
    return Image.merge("RGB", (r, g, b))


def generate_ela_png(source_path: Path, output_path: Path) -> bool:
    """
    Build an ELA map from source_path and write PNG to output_path.
    Returns True on success, False if the image could not be processed.
    """
    try:
        with Image.open(source_path) as im:
            im = _to_rgb_flat(im)
            im = _resize_if_huge(im)
            buf = BytesIO()
            im.save(buf, format="JPEG", quality=ELA_JPEG_QUALITY, optimize=True)
            buf.seek(0)
            with Image.open(buf) as rc:
                recompressed = rc.convert("RGB").copy()
            if recompressed.size != im.size:
                recompressed = recompressed.resize(im.size, Image.Resampling.LANCZOS)
            diff = ImageChops.difference(im, recompressed)
            ela = _amplify(diff)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            ela.save(output_path, format="PNG")
    except (OSError, UnidentifiedImageError, ValueError):
        return False
    return True


def compute_ela_score(source_path: Path) -> float | None:
    """
    Single number 0–100 from the same ELA recompression difference as generate_ela_png,
    without saving an image. Higher values suggest more mismatch (possible edits).

    Uses mean absolute difference across RGB, scaled to roughly align with batch
    thresholds: &lt;30 authentic band, 30–60 suspicious, &gt;60 high concern.
    Returns None if the file cannot be processed like generate_ela_png.
    """
    try:
        with Image.open(source_path) as im:
            im = _to_rgb_flat(im)
            im = _resize_if_huge(im)
            buf = BytesIO()
            im.save(buf, format="JPEG", quality=ELA_JPEG_QUALITY, optimize=True)
            buf.seek(0)
            with Image.open(buf) as rc:
                recompressed = rc.convert("RGB").copy()
            if recompressed.size != im.size:
                recompressed = recompressed.resize(im.size, Image.Resampling.LANCZOS)
            diff = ImageChops.difference(im, recompressed)
            arr = np.asarray(diff, dtype=np.float64)
            mean_diff = float(np.mean(arr))
    except (OSError, UnidentifiedImageError, ValueError):
        return None
    # Raw mean_diff is typically small for untouched JPEGs; scale into 0–100
    score = (mean_diff / 255.0) * _ELA_SCORE_SCALE
    return max(0.0, min(100.0, score))


def ela_static_relative_path(safe_upload_name: str) -> str:
    """
    Relative path under static/ for the ELA PNG for this upload filename.
    Includes extension in the base so photo.jpg and photo.png do not collide.
    """
    base = Path(safe_upload_name).name.replace(".", "_").replace("/", "_").replace(
        "\\", "_"
    )
    if not base:
        base = "image"
    return f"ela/{base}_ela.png"
