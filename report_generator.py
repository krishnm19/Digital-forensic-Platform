"""
Dynamic PDF Forensic Report Generator using ReportLab.
Produces highly professional, beautifully styled, and readable forensic reports.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.pdfgen import canvas

# Import existing analysis tools
from exiftool_metadata import extract_metadata
from metadata_intelligence import analyze_metadata_intelligence
from image_analysis import analyze_image_file
from ela import compute_ela_score
from batch_analysis import verify_image_magic_bytes
from hidden_data import scan_appended_data
from forensic_summary import build_forensic_summary
from advanced_tampering import run_advanced_tampering_analysis
from qr_decoder import decode_qr_from_image
from url_scanner import scan_url
from email_header_analyzer import analyze_email_headers
from database import get_db_connection

class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to dynamically compute and print total page count,
    while drawing a consistent, premium header and footer.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        
        # Draw top thin rule
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.75)
        self.line(36, 800, 559, 800)  # Margins: 36pt (0.5 in) from left, right
        
        # Header branding
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(colors.HexColor("#0F172A"))
        self.drawString(36, 805, "CYBER FORENSICS SUITE")
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawRightString(559, 805, "DIGITAL EVIDENCE ANALYSIS REPORT")
        
        # Draw bottom thin rule
        self.line(36, 45, 559, 45)
        
        # Footer text
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self.drawString(36, 32, f"Report Generated: {ts} | Forensic Intelligence System")
        
        page_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(559, 32, page_text)
        
        self.restoreState()

def generate_forensic_pdf(file_path: Path, filename: str) -> bytes:
    """
    Compile all forensics modules, formats the details into ReportLab Flowables,
    and returns the resulting PDF file bytes.
    """
    # 1. File Details
    ext = file_path.suffix.lower()
    is_image = ext in {".jpg", ".jpeg", ".png"}
    size_bytes = file_path.stat().st_size
    
    if size_bytes < 1024:
        size_str = f"{size_bytes} Bytes"
    elif size_bytes < 1024 * 1024:
        size_str = f"{size_bytes / 1024:.2f} KB"
    else:
        size_str = f"{size_bytes / (1024 * 1024):.2f} MB"
        
    # Calculate Hashes
    raw_bytes = file_path.read_bytes()
    md5_hash = hashlib.md5(raw_bytes).hexdigest()
    sha1_hash = hashlib.sha1(raw_bytes).hexdigest()
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

    # 2. Database Upload Timestamp
    upload_time = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT timestamp FROM scans WHERE type='file' AND target=? ORDER BY timestamp DESC LIMIT 1",
            (filename,)
        )
        row = cursor.fetchone()
        if row:
            upload_time = row["timestamp"]
        conn.close()
    except Exception:
        pass

    if not upload_time:
        try:
            mtime = file_path.stat().st_mtime
            upload_time = datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            upload_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # 3. Core Forensics Modules
    metadata_rows, metadata_error, raw_tags = extract_metadata(file_path)
    is_jpeg = filename.lower().endswith((".jpg", ".jpeg"))
    metadata_intel = analyze_metadata_intelligence(file_path, raw_tags, metadata_error, is_jpeg)
    appended_data = scan_appended_data(file_path)
    
    pillow_analysis = None
    pillow_error = None
    ela_score = None
    magic_ok = True
    advanced_tamper = None

    if is_image:
        pillow_analysis, pillow_error = analyze_image_file(file_path)
        magic_ok = verify_image_magic_bytes(file_path)
        computed = compute_ela_score(file_path)
        if computed is not None:
            ela_score = float(computed)
        
        # Advanced tampering
        try:
            # STATIC_FOLDER is relative to project root
            static_folder = Path(__file__).resolve().parent / "static"
            advanced_tamper = run_advanced_tampering_analysis(file_path, static_folder, filename)
        except Exception:
            pass
    else:
        pillow_error = "Image-only checks were skipped because this upload is not JPG/JPEG/PNG."

    forensic = build_forensic_summary(
        metadata_rows=metadata_rows,
        metadata_error=metadata_error,
        pillow_analysis=pillow_analysis,
        pillow_error=pillow_error,
        appended_data=appended_data,
    )

    # 4. Threat Assessment Calculation
    # Determine risk score and level
    malware_detected = 0 if magic_ok else 1
    
    score_val = 0
    if is_image and ela_score is not None:
        score_val = int(ela_score)
    elif forensic.conclusion == "Possibly Tampered":
        score_val = 70

    if not magic_ok:
        verdict_key = 'invalid'
        overall_score = 95
        threat_level = "High Risk"
        threat_color = "#EF4444"      # Red
        bg_card_color = "#FEE2E2"     # Soft Red
        border_card_color = "#FECACA"
    elif score_val > 60 or forensic.conclusion == "Possibly Tampered" or malware_detected:
        verdict_key = 'tampered'
        overall_score = max(score_val, 75)
        threat_level = "High Risk"
        threat_color = "#EF4444"
        bg_card_color = "#FEE2E2"
        border_card_color = "#FECACA"
    elif score_val > 30 or forensic.metadata_suspicious or appended_data.suspicious:
        verdict_key = 'suspicious'
        overall_score = max(score_val, 40)
        threat_level = "Suspicious"
        threat_color = "#F59E0B"      # Amber/Orange
        bg_card_color = "#FEF3C7"     # Soft Amber
        border_card_color = "#FDE68A"
    else:
        verdict_key = 'authentic'
        overall_score = max(score_val, 10)
        threat_level = "Safe"
        threat_color = "#10B981"      # Emerald Green
        bg_card_color = "#D1FAE5"     # Soft Green
        border_card_color = "#A7F3D0"

    # 5. Check other modules (QR code, email)
    # Check QR code
    qr_result = None
    qr_url_report = None
    try:
        qr_result = decode_qr_from_image(file_path)
        if qr_result.ok and qr_result.extracted_url:
            qr_url_report = scan_url(qr_result.extracted_url)
    except Exception:
        pass

    # Check Email headers
    email_report = None
    try:
        # Check if the file is a text format email header
        # Reads first 4KB to inspect standard markers
        head_sample = raw_bytes[:4096].decode("utf-8", errors="ignore")
        if any(marker in head_sample for marker in ["Delivered-To:", "Received:", "Return-Path:", "Subject:", "Message-ID:"]):
            email_report = analyze_email_headers(raw_bytes.decode("utf-8", errors="ignore"))
    except Exception:
        pass

    # 6. ReportLab styling initialization
    styles = getSampleStyleSheet()

    # Custom styling
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=2
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10,
        leading=12,
        textColor=colors.HexColor("#3B82F6"),
        spaceAfter=15
    )

    h1_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#334155")
    )

    bold_body_style = ParagraphStyle(
        'BoldBodyTextCustom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#0F172A")
    )

    bullet_style = ParagraphStyle(
        'BulletCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#334155"),
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=3
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        leading=10,
        textColor=colors.white
    )

    table_cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1E293B")
    )

    table_cell_bold_style = ParagraphStyle(
        'TableCellBold',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1E293B")
    )

    # Begin Flowables list
    story = []

    # Title & Subtitle block
    story.append(Paragraph("CYBER FORENSICS SUITE", title_style))
    story.append(Paragraph("DIGITAL EVIDENCE ANALYSIS REPORT", subtitle_style))
    story.append(Spacer(1, 4))

    # --- Section: Threat Assessment Card ---
    threat_html = f"""
    <font size=10 color='#334155'>Forensic Threat Level:</font><br/>
    <font size=16 color='{threat_color}'><b>{threat_level}</b></font><br/>
    <font size=9 color='#64748B'>Dynamic Risk Score: <b>{overall_score}/100</b></font><br/>
    <font size=9.5 color='#1E293B'>Conclusion: <b>{forensic.conclusion}</b></font>
    """
    
    # Simple card as a single-cell table with background
    card_table = Table([[Paragraph(threat_html, body_style)]], colWidths=[523])
    card_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor(bg_card_color)),
        ('BOX', (0,0), (-1,-1), 1.25, colors.HexColor(border_card_color)),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('LEFTPADDING', (0,0), (-1,-1), 12),
        ('RIGHTPADDING', (0,0), (-1,-1), 12),
    ]))
    story.append(card_table)
    story.append(Spacer(1, 10))

    # --- Section: File Information ---
    story.append(Paragraph("File Evidence Information", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))

    file_info_data = [
        [Paragraph("Uploaded File Name", table_cell_bold_style), Paragraph(filename, table_cell_style)],
        [Paragraph("File Format / Extension", table_cell_bold_style), Paragraph(ext.upper(), table_cell_style)],
        [Paragraph("File Size", table_cell_bold_style), Paragraph(size_str, table_cell_style)],
        [Paragraph("Upload Timestamp", table_cell_bold_style), Paragraph(upload_time, table_cell_style)],
    ]
    
    file_table = Table(file_info_data, colWidths=[130, 393])
    file_table.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(file_table)
    story.append(Spacer(1, 10))

    # --- Section: Cryptographic Integrity Hashes ---
    hash_story = []
    hash_story.append(Paragraph("Cryptographic Integrity Hashes", h1_style))
    hash_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    
    hash_style = ParagraphStyle(
        'HashValueStyle',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0F172A")
    )
    
    hash_data = [
        [Paragraph("Algorithm", table_header_style), Paragraph("Cryptographic Hash Value", table_header_style)],
        [Paragraph("MD5 Hash", table_cell_bold_style), Paragraph(md5_hash, hash_style)],
        [Paragraph("SHA-1 Hash", table_cell_bold_style), Paragraph(sha1_hash, hash_style)],
        [Paragraph("SHA-256 Hash", table_cell_bold_style), Paragraph(sha256_hash, hash_style)],
    ]
    
    hash_table = Table(hash_data, colWidths=[130, 393])
    hash_table.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#475569")),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#F8FAFC")]),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    hash_story.append(hash_table)
    story.append(KeepTogether(hash_story))
    story.append(Spacer(1, 10))

    # --- Section: Forensic Verdict Summary ---
    verdict_story = []
    verdict_story.append(Paragraph("Forensic Conclusion Summary", h1_style))
    verdict_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    
    # Verdict table
    verdict_rows = [
        [Paragraph("Metadata Suspicious?", table_cell_bold_style), 
         Paragraph("<font color='#EF4444'><b>YES</b></font>" if forensic.metadata_suspicious else ("Unknown" if forensic.metadata_unknown else "NO"), table_cell_style)],
        [Paragraph("Tampering Likely?", table_cell_bold_style), 
         Paragraph("<font color='#EF4444'><b>YES</b></font>" if forensic.tampering_likely else ("Unknown" if forensic.tampering_unknown else "NO"), table_cell_style)],
        [Paragraph("Hidden appended data?", table_cell_bold_style), 
         Paragraph("<font color='#EF4444'><b>YES</b></font>" if forensic.hidden_data_detected else "NO", table_cell_style)],
    ]
    verdict_table = Table(verdict_rows, colWidths=[130, 393])
    verdict_table.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    verdict_story.append(verdict_table)
    verdict_story.append(Spacer(1, 6))

    if forensic.reason_lines:
        verdict_story.append(Paragraph("<b>Heuristic Finding Analysis:</b>", bold_body_style))
        for line in forensic.reason_lines:
            verdict_story.append(Paragraph(f"• {line}", bullet_style))
            
    story.append(KeepTogether(verdict_story))
    story.append(Spacer(1, 10))

    # --- Section: Image Properties & ELA (If Image) ---
    if is_image:
        image_story = []
        image_story.append(Paragraph("Image Properties & ELA Tamper Analysis", h1_style))
        image_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        
        # Pillow analysis
        if pillow_analysis:
            props_data = [
                [Paragraph("Dimensions", table_cell_bold_style), Paragraph(f"{pillow_analysis.width} × {pillow_analysis.height} px", table_cell_style)],
                [Paragraph("Image Format", table_cell_bold_style), Paragraph(pillow_analysis.format_label, table_cell_style)],
                [Paragraph("Color Mode", table_cell_bold_style), Paragraph(pillow_analysis.mode, table_cell_style)],
                [Paragraph("Error Level Analysis (ELA)", table_cell_bold_style), Paragraph(f"<b>{score_val}/100</b> (recompression delta)", table_cell_style)],
            ]
            props_table = Table(props_data, colWidths=[130, 393])
            props_table.setStyle(TableStyle([
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
                ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
                ('LEFTPADDING', (0,0), (-1,-1), 8),
                ('RIGHTPADDING', (0,0), (-1,-1), 8),
            ]))
            image_story.append(props_table)
            image_story.append(Spacer(1, 6))

            if pillow_analysis.anomalies:
                image_story.append(Paragraph("<b>Image Property Anomalies:</b>", bold_body_style))
                for item in pillow_analysis.anomalies:
                    image_story.append(Paragraph(f"⚠️ {item}", bullet_style))
            else:
                image_story.append(Paragraph("No pillow anomalies detected (dimensions, formats, headers conform).", body_style))
        
        # Advanced tampering scores
        if advanced_tamper:
            image_story.append(Spacer(1, 6))
            image_story.append(Paragraph("<b>Advanced regional and frequency analyses:</b>", bold_body_style))
            
            tamper_headers = [
                [Paragraph("Analysis Dimension", table_header_style), Paragraph("Risk Score", table_header_style), Paragraph("Verdict Notes", table_header_style)]
            ]
            
            h_score = advanced_tamper.histogram.score if (hasattr(advanced_tamper, 'histogram') and advanced_tamper.histogram) else 0.0
            h_verdict = advanced_tamper.histogram.verdict if (hasattr(advanced_tamper, 'histogram') and advanced_tamper.histogram) else 'Normal'
            
            n_score = advanced_tamper.noise.score if (hasattr(advanced_tamper, 'noise') and advanced_tamper.noise) else 0.0
            n_verdict = advanced_tamper.noise.verdict if (hasattr(advanced_tamper, 'noise') and advanced_tamper.noise) else 'Normal'
            
            e_score = advanced_tamper.edges.score if (hasattr(advanced_tamper, 'edges') and advanced_tamper.edges) else 0.0
            e_verdict = advanced_tamper.edges.verdict if (hasattr(advanced_tamper, 'edges') and advanced_tamper.edges) else 'Normal'
            
            combined_score = advanced_tamper.combined_score if hasattr(advanced_tamper, 'combined_score') else 0.0
            
            tamper_rows = [
                [Paragraph("1. RGB Histogram Shape", table_cell_bold_style), Paragraph(f"{h_score:.1f}", table_cell_style), Paragraph(h_verdict, table_cell_style)],
                [Paragraph("2. Regional Noise (Laplacian)", table_cell_bold_style), Paragraph(f"{n_score:.1f}", table_cell_style), Paragraph(n_verdict, table_cell_style)],
                [Paragraph("3. Edge Distribution (Canny)", table_cell_bold_style), Paragraph(f"{e_score:.1f}", table_cell_style), Paragraph(e_verdict, table_cell_style)],
                [Paragraph("Combined Tamper Metric", table_cell_bold_style), Paragraph(f"<b>{combined_score:.1f} / 100</b>", table_cell_bold_style), Paragraph("Average composite", table_cell_bold_style)]
            ]
            
            tamper_table = Table(tamper_headers + tamper_rows, colWidths=[150, 80, 293])
            tamper_table.setStyle(TableStyle([
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1E293B")),
                ('ROWBACKGROUNDS', (0,1), (-1,-2), [colors.white, colors.HexColor("#F8FAFC")]),
                ('BACKGROUND', (0,-1), (-1,-1), colors.HexColor("#F1F5F9")),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
                ('LEFTPADDING', (0,0), (-1,-1), 8),
                ('RIGHTPADDING', (0,0), (-1,-1), 8),
            ]))
            image_story.append(Spacer(1, 4))
            image_story.append(tamper_table)

        story.append(KeepTogether(image_story))
        story.append(Spacer(1, 10))

    # --- Section: Trailing Bytes / Appended Data ---
    trail_story = []
    trail_story.append(Paragraph("Trailing Appended Data Scan", h1_style))
    trail_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    
    trail_color = "#EF4444" if appended_data.suspicious else "#10B981"
    trail_html = f"""
    Appended bytes status: <font color='{trail_color}'><b>{"Detected" if appended_data.suspicious else "None / Safe"}</b></font><br/>
    <b>Summary:</b> {appended_data.summary}<br/>
    <b>Details:</b> {appended_data.detail}
    """
    if appended_data.extra_bytes:
         trail_html += f"<br/><b>Extra bytes count:</b> {appended_data.extra_bytes} bytes after standard EOF signature."

    trail_table = Table([[Paragraph(trail_html, body_style)]], colWidths=[523])
    trail_table.setStyle(TableStyle([
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#F8FAFC")),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    trail_story.append(trail_table)
    story.append(KeepTogether(trail_story))
    story.append(Spacer(1, 10))

    # --- Section: Metadata Intelligence Alerts ---
    intel_story = []
    intel_story.append(Paragraph("Metadata Intelligence Analysis", h1_style))
    intel_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    
    if metadata_intel.note:
        intel_story.append(Paragraph(metadata_intel.note, body_style))
    else:
        if metadata_intel.device_line:
            intel_story.append(Paragraph(f"<b>Device Fingerprint:</b> {metadata_intel.device_line}", body_style))
            intel_story.append(Spacer(1, 4))
        if metadata_intel.gps_coordinates_text:
            intel_story.append(Paragraph(f"<b>Embedded GPS Coordinates:</b> {metadata_intel.gps_coordinates_text}", body_style))
            intel_story.append(Spacer(1, 4))
            
        intel_story.append(Paragraph("<b>Metadata Signals &amp; Flags:</b>", bold_body_style))
        for b in metadata_intel.badges:
            badge_icon = "🟢"
            if b.level == "suspicious":
                badge_icon = "⚠️"
            elif b.level == "high":
                badge_icon = "🚨"
            intel_story.append(Paragraph(f"{badge_icon} {b.text}", bullet_style))
            
    story.append(KeepTogether(intel_story))
    story.append(Spacer(1, 10))

    # --- Section: Timeline & Temporal Forensics ---
    timeline_story = []
    timeline_story.append(Paragraph("Timeline &amp; Temporal Forensics", h1_style))
    timeline_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    
    timeline_data = []
    
    # Try finding common date/time tags from raw_tags
    if raw_tags:
        for k, v in raw_tags.items():
            kl = k.lower()
            if any(x in kl for x in ("filemodifydate", "filecreatedate", "datetimeoriginal", "createdate", "modifydate")):
                timeline_data.append([Paragraph(k, table_cell_bold_style), Paragraph(str(v), table_cell_style)])
                
    if not timeline_data:
        # Default fallback to filesystem timestamps
        try:
            mtime = file_path.stat().st_mtime
            mtime_str = datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            timeline_data.append([Paragraph("OS File Modify Date", table_cell_bold_style), Paragraph(mtime_str, table_cell_style)])
        except Exception:
            pass
            
    if timeline_data:
        timeline_table = Table(timeline_data, colWidths=[180, 343])
        timeline_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))
        timeline_story.append(timeline_table)
        timeline_story.append(Spacer(1, 6))
        
    # Temporal anomalies summary
    temporal_anomalies = []
    for b in metadata_intel.badges:
        if b.level in ("suspicious", "high") and "time" in b.text.lower():
            temporal_anomalies.append(b.text)
            
    if temporal_anomalies:
        timeline_story.append(Paragraph("<b>Temporal Anomalies Detected:</b>", bold_body_style))
        for anomaly in temporal_anomalies:
            timeline_story.append(Paragraph(f"🚨 <font color='#EF4444'>{anomaly}</font>", bullet_style))
    else:
        timeline_story.append(Paragraph("✅ No timeline manipulation or out-of-order timestamps detected in metadata.", body_style))
        
    story.append(KeepTogether(timeline_story))
    story.append(Spacer(1, 10))

    # --- Section: Dynamic QR Scan findings (if applicable) ---
    if qr_result and qr_result.ok:
        qr_story = []
        qr_story.append(Paragraph("QR Code Payload &amp; Extraction Details", h1_style))
        qr_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        
        qr_rows = [
            [Paragraph("QR Code Status", table_cell_bold_style), Paragraph("Decoded Successfully", table_cell_style)],
            [Paragraph("Raw Payload Text", table_cell_bold_style), Paragraph(qr_result.payload or "—", table_cell_style)],
            [Paragraph("Extracted URL", table_cell_bold_style), Paragraph(qr_result.extracted_url or "None / No Link", table_cell_style)],
        ]
        
        if qr_result.error:
            qr_rows.append([Paragraph("Extraction Warning", table_cell_bold_style), Paragraph(f"<font color='#EF4444'>{qr_result.error}</font>", table_cell_style)])
            
        qr_table = Table(qr_rows, colWidths=[130, 393])
        qr_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))
        qr_story.append(qr_table)
        
        if qr_url_report:
            qr_story.append(Spacer(1, 6))
            qr_story.append(Paragraph(f"<b>Extracted URL Threat Assessment (Risk: {qr_url_report.risk_score}/100):</b>", bold_body_style))
            qr_story.append(Paragraph(f"Verdict: <b>{qr_url_report.verdict}</b> | Host: {qr_url_report.host}", body_style))
            for check in qr_url_report.checks:
                if check.status != 'pass':
                    qr_story.append(Paragraph(f"• <b>[{check.title}]</b> {check.detail} (+{check.risk_points} pts)", bullet_style))
                    
        story.append(KeepTogether(qr_story))
        story.append(Spacer(1, 10))

    # --- Section: Dynamic Email Analysis findings (if applicable) ---
    if email_report:
        email_story = []
        email_story.append(Paragraph("Email Header Analysis &amp; Routing Forensics", h1_style))
        email_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        
        email_rows = [
            [Paragraph("From Sender Address", table_cell_bold_style), Paragraph(email_report.from_address or "—", table_cell_style)],
            [Paragraph("Return-Path", table_cell_bold_style), Paragraph(email_report.return_path or "—", table_cell_style)],
            [Paragraph("Sender IP / Hop 1", table_cell_bold_style), Paragraph(email_report.sender_ip or "—", table_cell_style)],
            [Paragraph("SPF Authentication", table_cell_bold_style), Paragraph(str(email_report.spf_result).upper() if email_report.spf_result else "Redacted/None", table_cell_style)],
            [Paragraph("DKIM Authentication", table_cell_bold_style), Paragraph(str(email_report.dkim_result).upper() if email_report.dkim_result else "Redacted/None", table_cell_style)],
            [Paragraph("Spoofing Risk Verdict", table_cell_bold_style), Paragraph(f"<b>{email_report.phishing_verdict}</b> (Score: {email_report.risk_score}/100)", table_cell_style)],
        ]
        
        email_table = Table(email_rows, colWidths=[130, 393])
        email_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8FAFC")),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))
        email_story.append(email_table)
        
        if email_report.findings:
            email_story.append(Spacer(1, 6))
            email_story.append(Paragraph("<b>Security &amp; Spoofing Heuristics:</b>", bold_body_style))
            for f in email_report.findings:
                status_symbol = "🟢" if f.status == 'pass' else ("⚠️" if f.status == 'warn' else "🔴")
                email_story.append(Paragraph(f"{status_symbol} <b>[{f.title}]</b> {f.detail}", bullet_style))
                
        story.append(KeepTogether(email_story))
        story.append(Spacer(1, 10))

    # --- Section: Full Metadata EXIF Dump (Limit to first 30 tags to keep layout perfect) ---
    if metadata_rows:
        meta_story = []
        meta_story.append(Paragraph("EXIF &amp; Structural Metadata Findings (Sample)", h1_style))
        meta_story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        
        meta_headers = [
            [Paragraph("Metadata Tag Name", table_header_style), Paragraph("Extracted Value", table_header_style)]
        ]
        
        meta_rows_to_render = []
        for label, val in metadata_rows[:40]:  # Cap at 40 tags to ensure clean layout
            # Wrap values to prevent overflow
            val_cleaned = str(val).strip()
            meta_rows_to_render.append([
                Paragraph(label, table_cell_bold_style),
                Paragraph(val_cleaned, table_cell_style)
            ])
            
        meta_table = Table(meta_headers + meta_rows_to_render, colWidths=[150, 373])
        meta_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0F172A")),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#F8FAFC")]),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 6),
            ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ]))
        meta_story.append(meta_table)
        if len(metadata_rows) > 40:
            meta_story.append(Spacer(1, 4))
            meta_story.append(Paragraph(f"<i>* Note: Displaying first 40 of {len(metadata_rows)} metadata tags. Full tags are available in standard interactive tool console.</i>", body_style))
            
        story.append(KeepTogether(meta_story))

    # --- Document Generation Execution ---
    pdf_buffer = BytesIO()
    doc = SimpleDocTemplate(
        pdf_buffer,
        pagesize=A4,
        leftMargin=36,
        rightMargin=36,
        topMargin=54,
        bottomMargin=54
    )

    doc.build(story, canvasmaker=NumberedCanvas)
    pdf_bytes = pdf_buffer.getvalue()
    pdf_buffer.close()
    
    return pdf_bytes
