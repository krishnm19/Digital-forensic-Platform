"""
Detect simple "hidden" payload: bytes appended after the real image ends.

Many decoders (browsers, Pillow) stop at the first valid JPEG/PNG end and ignore
anything after. Attackers can append extra data (another file, a message, etc.)
without changing how the picture looks. This module does not read the payload
— it only checks whether the file on disk is longer than the format says it
should be.

JPEG:
  - JPEG is meant to end with a marker 0xFF 0xD9 (End Of Image). Anything after
    the last EOI in the file is not part of the JPEG bitstream.

PNG:
  - PNG is a sequence of chunks; the last must be IEND. The file should end
    immediately after that chunk's CRC. Extra bytes after IEND are not valid PNG.

Limitations (kept simple on purpose):
  - Does not detect steganography inside the image (LSB, etc.).
  - Does not validate full JPEG/PNG structure; only end-of-file vs end-of-image.
  - A malformed file may report "suspicious" for other reasons (no EOI).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
JPEG_EOI = b"\xff\xd9"


@dataclass
class AppendedDataResult:
    """Result of a trailing-bytes scan."""

    suspicious: bool
    summary: str
    extra_bytes: int | None
    detail: str


def _jpeg_trailing(data: bytes) -> AppendedDataResult:
    # Last EOI marks where a normal decoder stops; bytes after that are "extra".
    eoi = data.rfind(JPEG_EOI)
    if eoi == -1:
        return AppendedDataResult(
            True,
            "Possible issue: no JPEG end marker (EOI) found.",
            None,
            "A valid JPEG usually ends with 0xFF 0xD9. Missing EOI may mean "
            "truncation, corruption, or a non-JPEG file.",
        )
    end = eoi + len(JPEG_EOI)
    extra = len(data) - end
    if extra > 0:
        return AppendedDataResult(
            True,
            f"Extra data after JPEG end: {extra} byte(s).",
            extra,
            "Bytes appear after the final JPEG End Of Image marker. "
            "Viewers may ignore them; they could be hidden payloads or appended files.",
        )
    return AppendedDataResult(
        False,
        "No extra bytes after JPEG end.",
        0,
        "File length matches the last JPEG EOI position.",
    )


def _png_trailing(data: bytes) -> AppendedDataResult:
    # Walk chunks after the 8-byte signature until IEND; offset should equal file size.
    pos = len(PNG_SIG)
    n = len(data)
    if n < pos:
        return AppendedDataResult(
            True,
            "PNG file too small.",
            None,
            "Not enough data for a PNG signature and chunks.",
        )

    while pos < n:
        if pos + 8 > n:
            return AppendedDataResult(
                True,
                "Truncated PNG chunk header.",
                None,
                "Could not read chunk length and type.",
            )
        length = int.from_bytes(data[pos : pos + 4], "big")
        chunk_type = data[pos + 4 : pos + 8]
        pos += 8
        if pos + length + 4 > n:
            return AppendedDataResult(
                True,
                "Truncated PNG chunk data.",
                None,
                "Chunk extends past end of file.",
            )
        pos += length + 4  # skip data and CRC
        if chunk_type == b"IEND":
            extra = n - pos
            if extra > 0:
                return AppendedDataResult(
                    True,
                    f"Extra data after PNG IEND: {extra} byte(s).",
                    extra,
                    "Data after the IEND chunk is not part of the PNG. "
                    "It may be hidden content or an appended file.",
                )
            return AppendedDataResult(
                False,
                "No extra bytes after PNG IEND.",
                0,
                "File ends right after the IEND chunk CRC.",
            )

    return AppendedDataResult(
        True,
        "No IEND chunk found before end of file.",
        None,
        "PNG is invalid or incomplete.",
    )


def scan_appended_data(path: Path) -> AppendedDataResult:
    """
    Read the file and report whether bytes remain after the JPEG/PNG logical end.
    """
    try:
        data = path.read_bytes()
    except OSError as e:
        return AppendedDataResult(
            True,
            "Could not read file.",
            None,
            str(e),
        )

    if not data:
        return AppendedDataResult(
            True,
            "Empty file.",
            None,
            "No data to scan.",
        )

    if len(data) >= 2 and data[:2] == b"\xff\xd8":
        return _jpeg_trailing(data)
    if len(data) >= 8 and data[:8] == PNG_SIG:
        return _png_trailing(data)

    return AppendedDataResult(
        False,
        "Not a raw JPEG/PNG signature at file start.",
        None,
        "Trailing-byte check only runs for JPEG/PNG magic bytes. "
        "Open with Pillow to confirm format.",
    )
