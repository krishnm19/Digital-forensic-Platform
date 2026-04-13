"""
AI-based fake / deepfake-style image screening using torchvision EfficientNet-B0.

IMPORTANT (read before interpreting scores):
  - Public ImageNet weights describe "what object is in the image", NOT "was this made by AI".
  - Real deepfake detectors are trained on large labeled datasets. Without those weights,
    this module blends:
      (1) EfficientNet-B0 *embedding statistics* (frozen backbone) as a weak anomaly cue,
      (2) OpenCV Haar face detection + *texture / sharpness heuristics* on face crops,
      (3) an optional small CNN on the face crop whose *internal activations* add signals
          (the classifier head is only trusted if you load a trained checkpoint).
  - If you place a trained checkpoint (2-class head) at models/efficientnet_deepfake_classifier.pth
    or set DEEPFAKE_MODEL_PATH, the neural *classifier* output is used instead of the heuristic.

This is educational software — not court-grade evidence.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

# OpenCV is required for Haar face detection in the fallback path.
try:
    import cv2
except ImportError:
    cv2 = None  # type: ignore

# Torch / torchvision are optional at import time; analyze_image_deepfake() catches failures.
try:
    import torch
    import torch.nn as nn
    from PIL import Image
    from torchvision import transforms
    from torchvision.models import EfficientNet_B0_Weights, efficientnet_b0
except ImportError:
    torch = None  # type: ignore
    nn = None  # type: ignore
    Image = None  # type: ignore
    transforms = None  # type: ignore
    efficientnet_b0 = None  # type: ignore
    EfficientNet_B0_Weights = None  # type: ignore


# -----------------------------------------------------------------------------
# Paths & lazy singletons (first request may download ImageNet weights ~20MB)
# -----------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
DEFAULT_HEAD_CKPT = MODELS_DIR / "efficientnet_deepfake_classifier.pth"

# Cached models (one process = one load — fine for the Flask dev server)
_efficientnet: object | None = None
_efficientnet_has_trained_head: bool = False
_face_cnn: object | None = None
_device: object | None = None


def _get_device():
    """Prefer CUDA if available unless DEEPFAKE_FORCE_CPU=1 (helps low-RAM machines)."""
    if torch is None:
        return None
    if os.environ.get("DEEPFAKE_FORCE_CPU", "").lower() in ("1", "true", "yes"):
        return torch.device("cpu")
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def _checkpoint_path() -> Path | None:
    env = os.environ.get("DEEPFAKE_MODEL_PATH", "").strip()
    if env:
        p = Path(env)
        return p if p.is_file() else None
    return DEFAULT_HEAD_CKPT if DEFAULT_HEAD_CKPT.is_file() else None


# -----------------------------------------------------------------------------
# Small CNN on 128×128 face crops (only when PyTorch is available)
# -----------------------------------------------------------------------------
if nn is not None and torch is not None:

    class FaceRegionCNN(nn.Module):
        """
        Lightweight conv stack for face crops. The *digit* we trust for the UI is not the
        raw softmax of an untrained head — we combine activation statistics with classical
        Laplacian / entropy cues (see _score_face_crop_heuristic).
        """

        def __init__(self) -> None:
            super().__init__()
            self.features = nn.Sequential(
                nn.Conv2d(3, 32, kernel_size=3, padding=1),
                nn.BatchNorm2d(32),
                nn.ReLU(inplace=True),
                nn.MaxPool2d(2),
                nn.Conv2d(32, 64, kernel_size=3, padding=1),
                nn.BatchNorm2d(64),
                nn.ReLU(inplace=True),
                nn.MaxPool2d(2),
                nn.Conv2d(64, 128, kernel_size=3, padding=1),
                nn.BatchNorm2d(128),
                nn.ReLU(inplace=True),
                nn.AdaptiveAvgPool2d(1),
            )
            self.fc = nn.Linear(128, 2)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            z = self.features(x)
            z = z.flatten(1)
            return self.fc(z)

    def _get_face_cnn(device: torch.device):
        global _face_cnn
        if _face_cnn is None:
            m = FaceRegionCNN().to(device)
            m.eval()
            _face_cnn = m
        return _face_cnn

else:

    def _get_face_cnn(device):  # type: ignore[no-untyped-def]
        raise RuntimeError("PyTorch is not installed; face CNN is unavailable.")


# -----------------------------------------------------------------------------
# Classical computer-vision cues on a BGR face crop (always interpretable)
# -----------------------------------------------------------------------------
def _laplacian_variance_bgr(bgr: np.ndarray) -> float:
    """Higher variance usually means sharper detail (more high-frequency energy)."""
    assert cv2 is not None
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def _gray_entropy(gray: np.ndarray) -> float:
    """Shannon entropy of 256-bin histogram — very low can mean posterization / artifacts."""
    hist, _ = np.histogram(gray.ravel(), bins=256, range=(0, 256))
    p = hist.astype(np.float64)
    s = p.sum()
    if s <= 0:
        return 0.0
    p = p / s
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def _score_face_crop_classical_only(bgr_crop: np.ndarray) -> float:
    """Laplacian + entropy only — used when PyTorch is not installed."""
    gray = cv2.cvtColor(bgr_crop, cv2.COLOR_BGR2GRAY)
    lap = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    ent = _gray_entropy(gray)
    lap_n = min(1.0, lap / 400.0)
    ent_dev = abs(ent - 5.0) / 3.0
    ent_n = min(1.0, ent_dev)
    raw = 30.0 * (1.0 - lap_n) + 20.0 * ent_n
    return float(max(0.0, min(100.0, raw + 25.0)))


def _score_face_crop_heuristic(bgr_crop: np.ndarray, face_cnn: object, device: torch.device) -> float:
    """
    Map face crop pixels + shallow CNN activation strength to a 0–100 "synthetic-looking"
    *demo* score when no deepfake-trained head exists.

    Logic (heuristic only):
      - Very smooth faces (low Laplacian variance) sometimes correlate with heavy GAN
        smoothing — we nudge the score up modestly.
      - Extreme entropy values can hint at unnatural tone distributions.
      - Mean absolute activation of conv features captures local texture complexity.
    """
    gray = cv2.cvtColor(bgr_crop, cv2.COLOR_BGR2GRAY)
    lap = _laplacian_variance_bgr(bgr_crop)
    ent = _gray_entropy(gray)

    # Normalize Laplacian to roughly [0,1] for typical web images (tunable constants).
    lap_n = min(1.0, lap / 400.0)
    # Entropy for 8-bit gray max ~8; mid-range often "normal"
    ent_dev = abs(ent - 5.0) / 3.0
    ent_n = min(1.0, ent_dev)

    # CNN texture cue: run a forward pass; use activation magnitude, not untrained logits.
    rgb = cv2.cvtColor(bgr_crop, cv2.COLOR_BGR2RGB)
    t = torch.from_numpy(rgb.astype(np.float32) / 255.0).permute(2, 0, 1).unsqueeze(0)
    t = torch.nn.functional.interpolate(t, size=(128, 128), mode="bilinear", align_corners=False)
    t = t.to(device)
    with torch.no_grad():
        z = face_cnn.features(t)
        act = float(z.abs().mean().cpu())

    # act ~0.1–2.0 typical after random init + data — squash with tanh
    act_n = math.tanh(act)

    # Weighted blend → 0–100 (demo coefficients; not learned)
    raw = (
        28.0 * (1.0 - lap_n)  # smoother → slightly more suspicious in this demo
        + 22.0 * ent_n
        + 35.0 * (1.0 - act_n)  # unusually flat activations → nudge
    )
    return float(max(0.0, min(100.0, raw + 15.0)))


# -----------------------------------------------------------------------------
# EfficientNet-B0 embedding heuristic (when no trained 2-class head is available)
# -----------------------------------------------------------------------------
def _score_from_imagenet_embedding(emb: torch.Tensor) -> float:
    """
    emb: (1, 1280) from EfficientNet global pooled features (ImageNet pretrained).

    We do *not* claim these numbers separate real vs GAN faces without training.
    Instead we use simple statistics of the embedding as a weak "unusual pattern" cue
    for the lab demo when no deepfake checkpoint is present.
    """
    z = emb.squeeze(0)
    spread = float(z.abs().mean())
    zstd = float(z.std())
    # Tanh keeps output bounded; centers around typical ImageNet feature scales
    t1 = math.tanh((spread - 0.38) * 5.0)
    t2 = math.tanh((zstd - 0.45) * 4.0)
    return float(max(0.0, min(100.0, 48.0 + 22.0 * t1 + 18.0 * t2)))


def _load_efficientnet_b0(device: torch.device):
    """Build EfficientNet-B0 with a 2-logit head; load optional trained classifier weights."""
    global _efficientnet, _efficientnet_has_trained_head
    if _efficientnet is not None:
        return _efficientnet, _efficientnet_has_trained_head

    weights = EfficientNet_B0_Weights.IMAGENET1K_V1
    model = efficientnet_b0(weights=weights)
    in_f = model.classifier[1].in_features
    model.classifier = nn.Sequential(
        nn.Dropout(p=0.2, inplace=True),
        nn.Linear(in_f, 2),  # class 0 = "real", class 1 = "AI / synthetic" (if trained)
    )
    ckpt = _checkpoint_path()
    trained = False
    if ckpt is not None:
        try:
            try:
                state = torch.load(ckpt, map_location=device, weights_only=True)
            except TypeError:
                # Older PyTorch versions without weights_only
                state = torch.load(ckpt, map_location=device)
            model.classifier.load_state_dict(state, strict=True)
            trained = True
        except Exception:
            trained = False
    model = model.to(device)
    model.eval()
    _efficientnet = model
    _efficientnet_has_trained_head = trained
    return model, trained


def _efficientnet_preprocess_pil(pil_image: Image.Image):
    """Standard ImageNet normalization for EfficientNet."""
    t = transforms.Compose(
        [
            transforms.Resize(256),
            transforms.CenterCrop(224),
            transforms.ToTensor(),
            transforms.Normalize(
                mean=[0.485, 0.456, 0.406],
                std=[0.229, 0.224, 0.225],
            ),
        ]
    )
    return t(pil_image.convert("RGB")).unsqueeze(0)


def _run_efficientnet_branch(
    path: Path, device: torch.device
) -> tuple[float | None, str]:
    """
    Returns (score 0–100 likely AI-generated, note for explanation) or (None, error).
    """
    if Image is None or torch is None:
        return None, "PyTorch / PIL not available."
    try:
        pil = Image.open(path).convert("RGB")
    except Exception as e:
        return None, f"Could not open image: {e}"

    model, trained = _load_efficientnet_b0(device)
    tensor = _efficientnet_preprocess_pil(pil).to(device)

    with torch.no_grad():
        if trained:
            logits = model(tensor)
            probs = torch.softmax(logits, dim=1)[0, 1].item()  # index 1 = synthetic / fake
            score = probs * 100.0
            return score, "Used trained 2-class head on EfficientNet-B0 (your checkpoint)."
        emb = model.features(tensor)
        emb = model.avgpool(emb)
        emb = torch.flatten(emb, 1)
        score = _score_from_imagenet_embedding(emb)
        return score, (
            "No deepfake checkpoint found: used ImageNet embedding statistics as a weak demo cue "
            "(not a proven deepfake detector)."
        )


def _detect_largest_face_bgr(bgr: np.ndarray) -> np.ndarray | None:
    """Return largest face crop or None."""
    if cv2 is None:
        return None
    cascade_file = Path(cv2.data.haarcascades) / "haarcascade_frontalface_default.xml"
    cascade = cv2.CascadeClassifier(str(cascade_file))
    if cascade.empty():
        return None
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=4, minSize=(48, 48))
    if len(faces) == 0:
        return None
    # Largest box by area
    best = max(faces, key=lambda r: r[2] * r[3])
    x, y, w, h = [int(v) for v in best]
    h_img, w_img = bgr.shape[:2]
    x, y = max(0, x), max(0, y)
    w, h = min(w, w_img - x), min(h, h_img - y)
    if w < 16 or h < 16:
        return None
    return bgr[y : y + h, x : x + w]


def _run_opencv_face_fallback(path: Path, device: object | None) -> tuple[float | None, str]:
    """
    Haar cascade + FaceRegionCNN / classical blend — used when EfficientNet fails entirely
    or as part of the fusion when no trained head exists.
    """
    if cv2 is None:
        return None, "OpenCV not installed."
    try:
        bgr = cv2.imdecode(np.fromfile(path, dtype=np.uint8), cv2.IMREAD_COLOR)
        if bgr is None:
            bgr = cv2.imread(str(path))
    except Exception:
        bgr = cv2.imread(str(path))
    if bgr is None:
        return None, "OpenCV could not read the image."

    crop = _detect_largest_face_bgr(bgr)
    if crop is None:
        # No face: reuse whole-image Laplacian / entropy as weak global cue
        lap = _laplacian_variance_bgr(bgr)
        ent = _gray_entropy(cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY))
        lap_n = min(1.0, lap / 500.0)
        ent_dev = abs(ent - 5.0) / 3.0
        score = float(max(0.0, min(100.0, 35.0 + 25.0 * (1.0 - lap_n) + 15.0 * min(1.0, ent_dev))))
        return score, "No frontal face detected; used full-image sharpness / entropy heuristics only."

    if torch is None or device is None:
        score = _score_face_crop_classical_only(crop)
        return score, "Haar cascade face crop + classical texture only (PyTorch not installed)."

    face_cnn = _get_face_cnn(device)  # type: ignore[arg-type]
    score = _score_face_crop_heuristic(crop, face_cnn, device)  # type: ignore[arg-type]
    return score, "Haar cascade face crop + shallow CNN / texture heuristics."


@dataclass
class DeepfakeResult:
    """Serializable result for JSON + template."""

    ok: bool
    confidence_ai_generated_percent: float = 0.0
    verdict: str = ""
    verdict_key: str = ""  # high | uncertain | real
    explanation: str = ""
    used_trained_head: bool = False
    used_efficientnet_branch: bool = False
    used_face_fallback: bool = False
    error: str | None = None
    detail_lines: list[str] = field(default_factory=list)

    def to_json_dict(self) -> dict:
        return {
            "ok": self.ok,
            "confidence_ai_generated_percent": round(self.confidence_ai_generated_percent, 1),
            "bar_percent": int(round(max(0, min(100, self.confidence_ai_generated_percent)))),
            "verdict": self.verdict,
            "verdict_key": self.verdict_key,
            "explanation": self.explanation,
            "used_trained_head": self.used_trained_head,
            "used_efficientnet_branch": self.used_efficientnet_branch,
            "used_face_fallback": self.used_face_fallback,
            "error": self.error,
            "detail_lines": self.detail_lines,
        }


def _verdict_for_score(p: float) -> tuple[str, str]:
    """Map 0–100 'AI-likelihood' to UI copy (thresholds from product spec)."""
    if p > 70:
        return "🚨 Likely Deepfake / AI Generated", "high"
    if p >= 40:
        return "⚠️ Uncertain — Manual Review Recommended", "uncertain"
    return "✅ Likely Real Image", "real"


def analyze_image_deepfake(path: Path) -> DeepfakeResult:
    """
    Main entry: try EfficientNet-B0 branch, fuse with OpenCV face branch when appropriate,
    and always return a beginner-friendly explanation string.
    """
    global _device
    detail_lines: list[str] = []

    if torch is None:
        # Total fallback: OpenCV + classical cues only (no EfficientNet, no tiny CNN activations)
        if cv2 is None:
            return DeepfakeResult(
                ok=False,
                error="PyTorch and OpenCV are not available. Install torch, torchvision, and opencv-python.",
            )
        s_face, note_face = _run_opencv_face_fallback(path, None)
        if s_face is None:
            return DeepfakeResult(ok=False, error=note_face)
        v, vk = _verdict_for_score(s_face)
        return DeepfakeResult(
            ok=True,
            confidence_ai_generated_percent=s_face,
            verdict=v,
            verdict_key=vk,
            explanation=(
                "PyTorch was unavailable, so only OpenCV + classical texture heuristics ran. "
                + note_face
            ),
            used_trained_head=False,
            used_efficientnet_branch=False,
            used_face_fallback=True,
            detail_lines=[note_face],
        )

    _device = _get_device()
    assert _device is not None

    eff_score: float | None = None
    eff_note = ""
    trained_head = False

    try:
        eff_score, eff_note = _run_efficientnet_branch(path, _device)
        trained_head = _efficientnet_has_trained_head
        detail_lines.append(eff_note)
    except Exception as e:
        eff_score = None
        detail_lines.append(f"EfficientNet branch failed ({e}); falling back.")

    face_score: float | None = None
    face_note = ""
    try:
        face_score, face_note = _run_opencv_face_fallback(path, _device)
        detail_lines.append(face_note)
    except Exception as e:
        face_note = f"Face fallback failed: {e}"
        detail_lines.append(face_note)

    # Fusion policy:
    # - Trained 2-class head: trust EfficientNet probability, lightly blend with face heuristic for robustness.
    # - No checkpoint: average EfficientNet embedding score with face heuristic when both exist.
    if eff_score is None and face_score is None:
        return DeepfakeResult(
            ok=False,
            error="Could not compute any deepfake-related score.",
            detail_lines=detail_lines,
        )

    if trained_head and eff_score is not None:
        p = 0.85 * eff_score + 0.15 * (face_score if face_score is not None else eff_score)
    elif eff_score is not None and face_score is not None:
        p = 0.55 * eff_score + 0.45 * face_score
    elif eff_score is not None:
        p = eff_score
    else:
        p = face_score if face_score is not None else 0.0

    p = float(max(0.0, min(100.0, p)))
    v, vk = _verdict_for_score(p)

    explanation = (
        "The pipeline examined the full image with EfficientNet-B0 (ImageNet backbone) when possible, "
        "and/or looked for a frontal face with a Haar cascade to score texture on the face region. "
        "High scores mean the *heuristic* (or your trained head) considers the image more "
        "consistent with synthetic / AI-generated appearance — not proof."
    )

    return DeepfakeResult(
        ok=True,
        confidence_ai_generated_percent=p,
        verdict=v,
        verdict_key=vk,
        explanation=explanation,
        used_trained_head=trained_head,
        used_efficientnet_branch=eff_score is not None,
        used_face_fallback=face_score is not None,
        detail_lines=detail_lines,
    )
