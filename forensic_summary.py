"""
Combine simple signals into a short forensic-style summary.

Rules are intentionally basic and can produce false positives/negatives.
They are meant for education, not legal conclusions.
"""

from __future__ import annotations

from dataclasses import dataclass

from hidden_data import AppendedDataResult
from image_analysis import PillowAnalysis

# If these appear in ExifTool tag *values*, we treat metadata as "suspicious"
# (common editor / toolchain strings — heuristic only).
_METADATA_EDITOR_MARKERS = (
    "photoshop",
    "adobe",
    "gimp",
    "affinity",
    "pixelmator",
    "paint.net",
    "lightroom",
    "capture one",
    "darktable",
    "inkscape",
    "canva",
)


@dataclass
class ForensicReportSummary:
    """Displayed in the 'Forensic Report Summary' section."""

    metadata_suspicious: bool
    metadata_unknown: bool
    tampering_likely: bool
    tampering_unknown: bool
    hidden_data_detected: bool
    conclusion: str
    reason_lines: list[str]


def _metadata_has_editor_hints(
    metadata_rows: list[tuple[str, str]],
) -> bool:
    for _label, value in metadata_rows:
        if not isinstance(value, str):
            continue
        low = value.lower()
        for marker in _METADATA_EDITOR_MARKERS:
            if marker in low:
                return True
    return False


def build_forensic_summary(
    *,
    metadata_rows: list[tuple[str, str]],
    metadata_error: str | None,
    pillow_analysis: PillowAnalysis | None,
    pillow_error: str | None,
    appended_data: AppendedDataResult,
) -> ForensicReportSummary:
    metadata_unknown = metadata_error is not None
    metadata_suspicious = (
        not metadata_unknown and _metadata_has_editor_hints(metadata_rows)
    )

    tampering_unknown = pillow_error is not None
    tampering_likely = (
        not tampering_unknown
        and pillow_analysis is not None
        and bool(pillow_analysis.anomalies)
    )

    extra = appended_data.extra_bytes
    hidden_data_detected = extra is not None and extra > 0

    possibly_tampered = (
        metadata_suspicious
        or tampering_likely
        or appended_data.suspicious
    )
    conclusion = (
        "Possibly Tampered" if possibly_tampered else "Likely Authentic"
    )

    reasons: list[str] = []
    if metadata_suspicious:
        reasons.append("Metadata values mention common editing software or toolchain.")
    if metadata_unknown:
        reasons.append(
            "Metadata was not fully assessed (ExifTool missing, error, or no tags read)."
        )
    if tampering_likely:
        reasons.append("Pillow reported one or more image property anomalies.")
    if tampering_unknown:
        reasons.append("Image property checks (Pillow) were not available.")
    if hidden_data_detected:
        reasons.append(
            f"Extra data after the image end ({extra} byte(s))."
        )
    elif appended_data.suspicious:
        reasons.append(appended_data.summary)

    if not possibly_tampered:
        reasons = [
            "No editor hints in assessed metadata, no Pillow anomalies, and no trailing-byte issues."
        ]
        if metadata_unknown:
            reasons = [
                "Automated checks passed on available data; metadata was not fully assessed."
            ]

    return ForensicReportSummary(
        metadata_suspicious=metadata_suspicious,
        metadata_unknown=metadata_unknown,
        tampering_likely=tampering_likely,
        tampering_unknown=tampering_unknown,
        hidden_data_detected=hidden_data_detected,
        conclusion=conclusion,
        reason_lines=reasons,
    )
