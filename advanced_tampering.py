"""
Advanced tampering heuristics: histogram, regional noise, and Canny edges.

Scores are 0 (looks normal) to 100 (higher tamper risk). These are educational
heuristics, not court-grade proof — natural photos can trigger false positives.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:
    import cv2
except ImportError:
    cv2 = None  # type: ignore
import numpy as np

# Headless plotting (no GUI needed on server)
os.environ.setdefault("MPLBACKEND", "Agg")
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Downscale large images so analysis stays fast and memory-safe
MAX_ANALYSIS_SIDE = 1536


def _safe_static_base(safe_upload_name: str) -> str:
    """Filename base for outputs under static/tamper/ (no collisions between jpg/png)."""
    base = Path(safe_upload_name).name.replace(".", "_").replace("/", "_").replace("\\", "_")
    return base or "image"


def _load_bgr(path: Path, max_side: int = MAX_ANALYSIS_SIDE) -> np.ndarray | None:
    """Load image as BGR uint8; resize if longest side exceeds max_side."""
    bgr = cv2.imread(str(path))
    if bgr is None:
        return None
    h, w = bgr.shape[:2]
    m = max(h, w)
    if m > max_side:
        scale = max_side / m
        bgr = cv2.resize(
            bgr,
            (max(1, int(w * scale)), max(1, int(h * scale))),
            interpolation=cv2.INTER_AREA,
        )
    return bgr


def _score_to_badge(score: float) -> str:
    """Map 0–100 risk to template badge class."""
    if score < 34:
        return "normal"
    if score < 67:
        return "suspicious"
    return "high"


@dataclass
class MethodResult:
    """One advanced method: numeric score, verdict text, static image path, badge tier."""

    key: str
    score: float  # 0–100 tamper risk
    verdict: str
    badge: str  # normal | suspicious | high
    static_rel: str | None  # relative to static/, e.g. tamper/foo_hist.png
    detail: str
    error: str | None = None


@dataclass
class AdvancedTamperingReport:
    """All three methods plus averaged score for the UI progress bar."""

    histogram: MethodResult
    noise: MethodResult
    edges: MethodResult
    combined_score: float
    combined_percent: int  # 0–100 for CSS width


def _analyze_histogram(bgr: np.ndarray, out_png: Path) -> MethodResult:
    """
    Plot RGB histograms with matplotlib; flag unnatural smoothness or extreme spikes.

    Heuristics:
    - Very spiky histograms (peak/mean high) → posterization / selective edits.
    - Very low spread (std) in normalized gray histogram → unnaturally smooth tones.
    - Very low entropy → few dominant tone levels (possible heavy manipulation).
    """
    try:
        out_png.parent.mkdir(parents=True, exist_ok=True)
        try:
            colors = ("r", "g", "b")
            plt.figure(figsize=(7, 4))
            for i, col in enumerate(colors):
                hist = cv2.calcHist([bgr], [i], None, [256], [0, 256])
                plt.plot(hist.flatten(), color=col, alpha=0.75, label=col.upper())

            plt.title("RGB histogram")
            plt.xlabel("Pixel value")
            plt.ylabel("Count")
            plt.legend()
            plt.tight_layout()
            plt.savefig(out_png, dpi=110, bbox_inches="tight")
        finally:
            plt.close("all")

        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        hist_g = cv2.calcHist([gray], [0], None, [256], [0, 256]).flatten().astype(float)
        hist_g /= hist_g.sum() + 1e-9
        peak_ratio = float(hist_g.max() / (hist_g.mean() + 1e-9))
        flatness = float(np.std(hist_g))
        entropy = float(-np.sum(hist_g * np.log2(hist_g + 1e-15)))

        risk = 0.0
        detail_parts: list[str] = []
        if peak_ratio > 18:
            risk += 38
            detail_parts.append(f"Strong histogram spike (peak/mean ≈ {peak_ratio:.1f}).")
        if flatness < 0.012:
            risk += 35
            detail_parts.append("Histogram unusually smooth — possible tone manipulation.")
        if entropy < 4.5 and gray.size > 5000:
            risk += 28
            detail_parts.append(f"Low tone entropy ({entropy:.1f} bits) — few dominant levels.")

        risk = min(100.0, risk)
        verdict = (
            "⚠️ Possible tone manipulation"
            if risk >= 34
            else "Histogram shape looks typical for this heuristic."
        )
        if risk >= 67:
            verdict = "⚠️ Possible tone manipulation (strong signal)"

        return MethodResult(
            "histogram",
            risk,
            verdict,
            _score_to_badge(risk),
            f"tamper/{out_png.name}",
            " ".join(detail_parts) if detail_parts else "No strong histogram anomalies.",
            None,
        )
    except Exception as e:
        return MethodResult(
            "histogram",
            0.0,
            "Histogram analysis failed.",
            "normal",
            None,
            "",
            str(e),
        )


def _analyze_noise(bgr: np.ndarray, out_png: Path) -> MethodResult:
    """
    Compare Laplacian (high-frequency) noise strength across a coarse grid.

    If noise level varies a lot between regions, pasted/spliced content is more likely.
    (Natural camera noise is often more uniform across the frame at this scale.)

    Saves a color heatmap of |Laplacian| so you can see noise intensity visually.
    """
    try:
        out_png.parent.mkdir(parents=True, exist_ok=True)
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32) / 255.0
        lap = cv2.Laplacian(gray, cv2.CV_32F)
        noise_mag = np.abs(lap)

        norm = cv2.normalize(noise_mag, None, 0, 255, cv2.NORM_MINMAX).astype(np.uint8)
        heat = cv2.applyColorMap(norm, cv2.COLORMAP_JET)
        cv2.imwrite(str(out_png), heat)

        h, w = noise_mag.shape
        rows, cols = 6, 6
        rh, cw = h // rows, w // cols
        cell_stds: list[float] = []
        for r in range(rows):
            for c in range(cols):
                patch = noise_mag[r * rh : (r + 1) * rh, c * cw : (c + 1) * cw]
                if patch.size == 0:
                    continue
                cell_stds.append(float(np.std(patch)))

        if len(cell_stds) < 4:
            return MethodResult(
                "noise",
                0.0,
                "Image too small for regional noise check.",
                "normal",
                None,
                "",
                None,
            )

        cell_arr = np.array(cell_stds, dtype=np.float64)
        cv_noise = float(np.std(cell_arr) / (np.mean(cell_arr) + 1e-9))
        # Empirical scaling: CV > ~0.35 often worth a second look
        risk = min(100.0, cv_noise * 130.0)

        verdict = (
            "⚠️ Possible region manipulation"
            if risk >= 34
            else "Noise consistency looks typical."
        )
        if risk >= 67:
            verdict = "⚠️ Possible region manipulation (strong signal)"

        detail = f"Regional noise CV ≈ {cv_noise:.3f} (higher = more inconsistent)."
        return MethodResult(
            "noise",
            risk,
            verdict,
            _score_to_badge(risk),
            f"tamper/{out_png.name}",
            detail,
            None,
        )
    except Exception as e:
        return MethodResult(
            "noise",
            0.0,
            "Noise analysis failed.",
            "normal",
            None,
            "",
            str(e),
        )


def _analyze_edges(bgr: np.ndarray, out_png: Path) -> MethodResult:
    """
    Canny edge map + simple ghosting proxy: many edges that align with shifted edges.

    Double / ghost edges (common near splicing) can raise this proxy score.
    """
    try:
        out_png.parent.mkdir(parents=True, exist_ok=True)
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        gray = cv2.GaussianBlur(gray, (5, 5), 0)
        edges = cv2.Canny(gray, 50, 150)
        # Save edge map as BGR for easy viewing
        cv2.imwrite(str(out_png), edges)

        e = edges.astype(np.float32) / 255.0
        # Shifted overlap: ghost lines often appear a few pixels apart
        shift_x = np.roll(e, 3, axis=1)
        shift_y = np.roll(e, 3, axis=0)
        ghost_x = float((e * shift_x).sum() / (e.sum() + 1e-9))
        ghost_y = float((e * shift_y).sum() / (e.sum() + 1e-9))
        ghost = max(ghost_x, ghost_y)

        edge_ratio = float(np.mean(e))
        risk = min(100.0, ghost * 220.0 + max(0.0, (edge_ratio - 0.12) * 200.0))

        verdict = (
            "⚠️ Suspicious edge patterns detected"
            if risk >= 34
            else "Edge map looks typical."
        )
        if risk >= 67:
            verdict = "⚠️ Suspicious edge patterns detected (strong signal)"

        detail = (
            f"Ghost-edge proxy ≈ {ghost:.3f}; edge density ≈ {edge_ratio:.3f}."
        )
        return MethodResult(
            "edges",
            risk,
            verdict,
            _score_to_badge(risk),
            f"tamper/{out_png.name}",
            detail,
            None,
        )
    except Exception as e:
        return MethodResult(
            "edges",
            0.0,
            "Edge analysis failed.",
            "normal",
            None,
            "",
            str(e),
        )


def run_advanced_tampering_analysis(
    source_path: Path,
    static_root: Path,
    safe_upload_name: str,
) -> AdvancedTamperingReport:
    """
    Run all three analyses, save images under static/tamper/, return scores + paths.

    static_root is the Flask static folder (e.g. app/static).
    Returns error results if OpenCV is unavailable.
    """
    if cv2 is None:
        err = "Advanced tampering analysis unavailable: OpenCV not installed."
        return AdvancedTamperingReport(
            MethodResult("histogram", 0.0, err, "normal", None, "", err),
            MethodResult("noise", 0.0, err, "normal", None, "", err),
            MethodResult("edges", 0.0, err, "normal", None, "", err),
            0.0,
            0,
        )
    base = _safe_static_base(safe_upload_name)
    tamper_dir = static_root / "tamper"
    hist_path = tamper_dir / f"{base}_hist.png"
    edge_path = tamper_dir / f"{base}_edges.png"

    bgr = _load_bgr(source_path)
    if bgr is None:
        err = "Could not read image for advanced analysis."
        return AdvancedTamperingReport(
            MethodResult("histogram", 0.0, err, "normal", None, "", err),
            MethodResult("noise", 0.0, err, "normal", None, "", err),
            MethodResult("edges", 0.0, err, "normal", None, "", err),
            0.0,
            0,
        )

    noise_path = tamper_dir / f"{base}_noise.png"
    h = _analyze_histogram(bgr, hist_path)
    n = _analyze_noise(bgr, noise_path)
    e = _analyze_edges(bgr, edge_path)

    scores = [x.score for x in (h, n, e) if x.error is None]
    combined = float(sum(scores) / len(scores)) if scores else 0.0
    combined_pct = int(round(combined))

    return AdvancedTamperingReport(
        histogram=h,
        noise=n,
        edges=e,
        combined_score=combined,
        combined_percent=min(100, max(0, combined_pct)),
    )
