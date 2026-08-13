"""
Run Phil Harvey's ExifTool via subprocess and parse JSON output for display.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

# Do not hang on huge or problematic files
EXIFTOOL_TIMEOUT_SEC = 30

# Skip tags that are usually huge binary blobs
SKIP_TAGS = frozenset(
    {
        "ThumbnailImage",
        "PreviewImage",
        "PhotoshopThumbnail",
        "JpgFromRaw",
        "OtherImage",
    }
)


def resolve_exiftool_executable() -> str | None:
    """
    Return the ExifTool command to run: EXIFTOOL_PATH env, else 'exiftool' on PATH.
    """
    custom = os.environ.get("EXIFTOOL_PATH", "").strip()
    if custom:
        p = Path(custom)
        if p.is_file():
            return str(p)
        found = shutil.which(custom)
        if found:
            return found
        return None
    return shutil.which("exiftool") or shutil.which("exiftool.exe")


def _format_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        if len(value) > 800:
            return value[:800] + " … (truncated)"
        return value
    if isinstance(value, list):
        text = json.dumps(value, ensure_ascii=False, indent=2)
        if len(text) > 1200:
            return text[:1200] + " … (truncated)"
        return text
    if isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False, indent=2)
        if len(text) > 1200:
            return text[:1200] + " … (truncated)"
        return text
    return str(value)


def extract_metadata(
    file_path: Path,
) -> tuple[list[tuple[str, str]], str | None, dict[str, object] | None]:
    """
    Run ExifTool on file_path and return:
      - sorted list of (tag, value) for display
      - error_message (None if OK)
      - raw_tags: first JSON object from ExifTool for programmatic checks (None on error)

    The raw_tags dict uses ExifTool -G1 style keys, e.g. "[EXIF] Model".
    """
    if not file_path.is_file():
        return [], "File not found.", None

    exe = resolve_exiftool_executable()
    if not exe:
        return (
            [],
            (
                "ExifTool was not found. Install it and ensure it is on your PATH, "
                "or set EXIFTOOL_PATH to the full path of the exiftool executable. "
                "See EXIFTOOL.md for installation steps."
            ),
            None,
        )

    cmd = [
        exe,
        "-json",
        "-n",
        "-q",
        "-G1",
        str(file_path),
    ]

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=EXIFTOOL_TIMEOUT_SEC,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "ExifTool took too long and was stopped.", None
    except OSError as e:
        return [], f"Could not run ExifTool: {e}", None

    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout or "").strip()
        msg = f"ExifTool exited with an error (code {completed.returncode})."
        if err:
            msg += f" {err[:500]}"
        return [], msg, None

    try:
        data = json.loads(completed.stdout or "[]")
    except json.JSONDecodeError as e:
        return [], f"Could not read ExifTool output: {e}", None

    if not data or not isinstance(data[0], dict):
        return [], None, None

    tags = data[0]
    rows: list[tuple[str, str]] = []
    for key in sorted(tags.keys()):
        if key in SKIP_TAGS:
            continue
        rows.append((key, _format_value(tags[key])))

    # Same tag dict used by metadata intelligence (do not mutate)
    return rows, None, dict(tags)
