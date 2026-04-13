"""
Build a single PDF report for batch analysis using fpdf2 (no extra GUI deps).
"""

from __future__ import annotations

from datetime import datetime, timezone

from fpdf import FPDF


def build_batch_pdf_bytes(rows: list[dict]) -> bytes:
    """
    Render all batch rows into one landscape PDF table.

    Uses core Helvetica; ASCII-only text for broad compatibility.
    """
    pdf = FPDF(orientation="L", unit="mm", format="A4")
    pdf.set_margins(12, 12, 12)
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Digital Forensics - Batch Analysis Report", ln=1)
    pdf.set_font("Helvetica", size=8)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pdf.cell(0, 5, f"Generated: {ts}", ln=1)
    pdf.ln(4)

    # Column widths (mm) for landscape A4
    w_name, w_md5, w_ok, w_score, w_hide, w_ver = 50, 68, 16, 20, 16, 72
    line_h = 7

    def header_row() -> None:
        pdf.set_font("Helvetica", "B", 7)
        pdf.cell(w_name, line_h, "Filename", border=1, align="C")
        pdf.cell(w_md5, line_h, "MD5", border=1, align="C")
        pdf.cell(w_ok, line_h, "Type OK", border=1, align="C")
        pdf.cell(w_score, line_h, "ELA score", border=1, align="C")
        pdf.cell(w_hide, line_h, "Hidden", border=1, align="C")
        pdf.cell(w_ver, line_h, "Verdict", border=1, align="C")
        pdf.ln(line_h)

    header_row()

    pdf.set_font("Helvetica", size=6.5)

    def trunc(text: str, max_len: int) -> str:
        t = " ".join(text.splitlines())
        return t if len(t) <= max_len else t[: max_len - 2] + ".."

    for row in rows:
        if pdf.get_y() > 185:
            pdf.add_page()
            header_row()
            pdf.set_font("Helvetica", size=6.5)

        fn = trunc(str(row.get("filename", "")), 42)
        md5 = str(row.get("md5", ""))
        ok = "Yes" if row.get("file_type_valid") else "No"
        sc = row.get("ela_score")
        score_s = f"{float(sc):.1f}" if isinstance(sc, (int, float)) else "N/A"
        hid = "Yes" if row.get("hidden_data_yes") else "No"
        ver = trunc(str(row.get("verdict", "")), 44)

        pdf.cell(w_name, line_h, fn, border=1)
        pdf.cell(w_md5, line_h, md5, border=1)
        pdf.cell(w_ok, line_h, ok, border=1, align="C")
        pdf.cell(w_score, line_h, score_s, border=1, align="C")
        pdf.cell(w_hide, line_h, hid, border=1, align="C")
        pdf.cell(w_ver, line_h, ver, border=1)
        pdf.ln(line_h)

    pdf.ln(5)
    pdf.set_font("Helvetica", "I", 7)
    pdf.multi_cell(
        0,
        4,
        "ELA score: 0-100 heuristic from recompression difference. "
        "Bands: under 30 likely authentic, 30-60 suspicious, over 60 likely tampered. "
        "Educational use only.",
    )

    # Second page: one line per file from ExifTool (metadata extraction was run for each row)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, "Metadata extraction (ExifTool)", ln=1)
    pdf.set_font("Helvetica", size=7)
    for row in rows:
        fn = trunc(str(row.get("filename", "")), 60)
        note = str(row.get("metadata_note", ""))[:400]
        pdf.multi_cell(0, 4, f"{fn}: {note}")
        pdf.ln(1)

    raw = pdf.output()
    return bytes(raw) if raw is not None else b""
