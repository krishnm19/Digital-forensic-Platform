import json
import os
import secrets
from io import BytesIO
from pathlib import Path


from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from advanced_tampering import run_advanced_tampering_analysis
from ela import ela_static_relative_path, generate_ela_png
from exiftool_metadata import extract_metadata
from metadata_intelligence import analyze_metadata_intelligence
from forensic_summary import build_forensic_summary
from hidden_data import scan_appended_data
from image_analysis import analyze_image_file
from batch_analysis import analyze_batch_file
from batch_report import build_batch_pdf_bytes
from image_compare import run_comparison
from deepfake_ai import analyze_image_deepfake
from url_scanner import scan_url
from qr_scanner import analyze_qr_image
from email_header_analyzer import analyze_email_headers
from database import init_db, log_url_scan, log_file_scan, get_dashboard_stats, get_db_connection

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
COMPARE_UPLOAD_FOLDER = UPLOAD_FOLDER / "compare"
BATCH_UPLOAD_FOLDER = UPLOAD_FOLDER / "batch_uploads"
BATCH_DATA_FOLDER = UPLOAD_FOLDER / "batch_data"
QR_UPLOAD_FOLDER = UPLOAD_FOLDER / "qr"
STATIC_FOLDER = BASE_DIR / "static"
# Image-only features (ELA, deepfake, compare) still use these extensions.
IMAGE_EXTENSIONS = {"jpg", "jpeg", "png"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-change-in-production")
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
# Higher limit so multiple images can be posted in one batch (single file upload still allowed)
app.config["MAX_CONTENT_LENGTH"] = 80 * 1024 * 1024  # 80 MB

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
COMPARE_UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
BATCH_UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
BATCH_DATA_FOLDER.mkdir(parents=True, exist_ok=True)
QR_UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
(STATIC_FOLDER / "compare").mkdir(parents=True, exist_ok=True)

# Initialise the database at import time so the schema exists whether Flask is
# started via `python app.py` (dev) or imported by a WSGI server (Vercel, gunicorn).
try:
    init_db()
except Exception as _db_init_err:
    import logging
    logging.getLogger(__name__).warning("DB init failed at startup: %s", _db_init_err)

def allowed_file(filename: str) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in IMAGE_EXTENSIONS


def is_image_filename(filename: str) -> bool:
    """True when filename extension maps to supported image analysis formats."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in IMAGE_EXTENSIONS


def resolve_uploaded_file(filename: str) -> str | None:
    """
    If filename refers to a real file in uploads/, return the safe filename.
    Supports both images and non-image files.
    """
    if not filename:
        return None
    safe_name = secure_filename(filename)
    if not safe_name:
        return None
    path = UPLOAD_FOLDER / safe_name
    if not path.is_file():
        return None
    return safe_name


def resolve_qr_file(filename: str) -> str | None:
    """Validate a file under uploads/qr/ (image extension, exists)."""
    if not filename:
        return None
    safe_name = secure_filename(filename)
    if not is_image_filename(safe_name):
        return None
    path = QR_UPLOAD_FOLDER / safe_name
    if not path.is_file():
        return None
    return safe_name


def resolve_compare_file(filename: str) -> str | None:
    """Validate a file under uploads/compare/ (allowed image extension, exists)."""
    if not filename:
        return None
    safe_name = secure_filename(filename)
    if not is_image_filename(safe_name):
        return None
    path = COMPARE_UPLOAD_FOLDER / safe_name
    if not path.is_file():
        return None
    return safe_name


def _valid_batch_token(token: str) -> bool:
    """Batch result PDFs use 32-char hex tokens from secrets.token_hex(16)."""
    if len(token) != 32:
        return False
    try:
        bytes.fromhex(token)
    except ValueError:
        return False
    return True


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/url-scanner", methods=["GET", "POST"])
def url_scanner():
    """Analyze a pasted URL for common phishing-style indicators."""
    if request.method == "POST":
        raw = (request.form.get("url") or "").strip()
        if not raw:
            flash("Please enter a URL to scan.", "error")
            return redirect(url_for("url_scanner"))

        report = scan_url(raw)
        if report is None:
            flash("Could not parse that URL. Check the format and try again.", "error")
            return render_template("url_scanner.html", submitted_url=raw)

        # Log URL scan to database
        log_url_scan(report.url, report.verdict_key, report.risk_score)

        return render_template("url_scanner_result.html", report=report)

    return render_template("url_scanner.html")


@app.route("/qr-scanner", methods=["GET", "POST"])
def qr_scanner():
    """Upload a QR image, decode URL, and run URL Scanner on the extracted link."""
    if request.method == "POST":
        file = request.files.get("qr_image")
        if not file or not file.filename or not file.filename.strip():
            flash("Please choose a QR code image (JPG or PNG).", "error")
            return redirect(url_for("qr_scanner"))

        if not is_image_filename(file.filename):
            flash("Only JPG, JPEG, and PNG images are allowed.", "error")
            return redirect(url_for("qr_scanner"))

        token = secrets.token_hex(8)
        ext = file.filename.rsplit(".", 1)[1].lower()
        disk_name = secure_filename(f"{token}_qr.{ext}")
        if not disk_name:
            flash("Invalid file name. Please rename your image and try again.", "error")
            return redirect(url_for("qr_scanner"))

        save_path = QR_UPLOAD_FOLDER / disk_name
        file.save(save_path)

        outcome = analyze_qr_image(save_path, disk_name)
        if not outcome.decode.ok and not outcome.decode.extracted_url:
            flash(outcome.decode.error or "Could not decode QR code.", "error")
            return render_template("qr_scanner_result.html", outcome=outcome)

        # Log URL scan if a URL was successfully extracted and scanned
        if outcome.url_report:
            log_url_scan(outcome.url_report.url, outcome.url_report.verdict_key, outcome.url_report.risk_score)

        return render_template("qr_scanner_result.html", outcome=outcome)

    return render_template("qr_scanner.html")


@app.route("/qr/uploads/<filename>")
def qr_uploads(filename):
    """Serve uploaded QR images for preview on the results page."""
    safe_name = resolve_qr_file(filename)
    if safe_name is None:
        abort(404)
    return send_from_directory(str(QR_UPLOAD_FOLDER), safe_name)


@app.route("/email-analyzer", methods=["GET", "POST"])
def email_analyzer():
    """Parse raw email headers and assess phishing / authentication risk."""
    if request.method == "POST":
        raw = (request.form.get("headers") or "").strip()
        if not raw:
            flash("Please paste email headers to analyze.", "error")
            return redirect(url_for("email_analyzer"))

        report = analyze_email_headers(raw)
        if report is None:
            flash("No header content to analyze.", "error")
            return render_template("email_analyzer.html", submitted_headers=raw)

        return render_template("email_analyzer_result.html", report=report)

    return render_template("email_analyzer.html")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        if "file" not in request.files:
            flash("Something went wrong: no file was sent. Please try again.", "error")
            return redirect(url_for("upload"))

        file = request.files["file"]

        if file.filename is None or file.filename.strip() == "":
            flash("No file selected. Please choose a file first.", "error")
            return redirect(url_for("upload"))

        safe_name = secure_filename(file.filename)
        if not safe_name:
            flash("Invalid file name. Please rename your file and try again.", "error")
            return redirect(url_for("upload"))

        save_path = UPLOAD_FOLDER / safe_name
        file.save(save_path)
        flash("Upload successful!", "success")
        return redirect(url_for("upload_result", filename=safe_name))

    return render_template("upload.html")


@app.route("/compare", methods=["GET", "POST"])
def compare():
    """
    Image comparison: upload two images, then show hashes, pixel diff, similarity, verdict.
    """
    if request.method == "POST":
        f1 = request.files.get("image1")
        f2 = request.files.get("image2")

        if not f1 or not f2 or not f1.filename or not f2.filename:
            flash("Please choose both images (JPG or PNG).", "error")
            return redirect(url_for("compare"))

        if not is_image_filename(f1.filename) or not is_image_filename(f2.filename):
            flash("Only JPG, JPEG, and PNG images are allowed.", "error")
            return redirect(url_for("compare"))

        # Unique prefix so two users' uploads never overwrite each other
        token = secrets.token_hex(8)
        ext1 = f1.filename.rsplit(".", 1)[1].lower()
        ext2 = f2.filename.rsplit(".", 1)[1].lower()
        name1 = secure_filename(f"{token}_1.{ext1}")
        name2 = secure_filename(f"{token}_2.{ext2}")
        if not name1 or not name2:
            flash("Invalid file names. Please rename your images and try again.", "error")
            return redirect(url_for("compare"))

        path1 = COMPARE_UPLOAD_FOLDER / name1
        path2 = COMPARE_UPLOAD_FOLDER / name2
        f1.save(path1)
        f2.save(path2)

        # Difference PNG goes under static/ so Flask's static route can serve it
        diff_filename = f"{token}_diff.png"
        diff_path = STATIC_FOLDER / "compare" / diff_filename
        # Hashes, Pillow difference image, numpy similarity — see image_compare.py
        result = run_comparison(path1, path2, diff_path)

        return render_template(
            "compare_result.html",
            image1_url=url_for("compare_uploads", filename=name1),
            image2_url=url_for("compare_uploads", filename=name2),
            diff_url=url_for("static", filename=f"compare/{diff_filename}"),
            **result,
        )

    return render_template("compare.html")


@app.route("/batch", methods=["GET", "POST"])
def batch():
    """
    Multi-file upload: run metadata, ELA score, magic-byte check, MD5, hidden-data scan per file.
    Results stored as JSON keyed by token; results page and PDF read that JSON.
    """
    if request.method == "POST":
        # "files" is the multi-select input name (HTML multiple attribute)
        uploaded = request.files.getlist("files")
        valid_items = [f for f in uploaded if f and f.filename and f.filename.strip()]
        if not valid_items:
            flash("Please choose at least one file.", "error")
            return redirect(url_for("batch"))

        token = secrets.token_hex(16)
        rows: list[dict] = []

        for idx, f in enumerate(valid_items):
            orig_safe = secure_filename(f.filename)
            if not orig_safe:
                orig_safe = f"file_{idx + 1}.bin"
            disk_name = secure_filename(f"{token}_{idx}_{orig_safe}")
            save_path = BATCH_UPLOAD_FOLDER / disk_name
            f.save(save_path)
            res = analyze_batch_file(save_path, orig_safe)
            rows.append(res)
            
            # Log batch file scan to database
            ela_score_val = int(res["ela_score"]) if res["ela_score"] is not None else 0
            malware_val = 0 if res["file_type_valid"] else 1
            verdict_val = res["row_class"]
            log_file_scan(orig_safe, verdict_val, ela_score_val, malware_val)

        if not rows:
            flash("No files could be processed.", "error")
            return redirect(url_for("batch"))

        out_json = BATCH_DATA_FOLDER / f"{token}.json"
        out_json.write_text(
            json.dumps({"rows": rows}, indent=2),
            encoding="utf-8",
        )
        return redirect(url_for("batch_results", token=token))

    return render_template("batch.html")


@app.route("/batch/results/<token>")
def batch_results(token):
    """Show the batch table after POST; data is loaded from server-side JSON."""
    if not _valid_batch_token(token):
        abort(404)
    path = BATCH_DATA_FOLDER / f"{token}.json"
    if not path.is_file():
        abort(404)
    data = json.loads(path.read_text(encoding="utf-8"))
    return render_template(
        "batch_results.html",
        rows=data["rows"],
        batch_token=token,
    )


@app.route("/batch/report/<token>")
def batch_report_pdf(token):
    """Regenerate PDF from the same JSON snapshot as the results page."""
    if not _valid_batch_token(token):
        abort(404)
    path = BATCH_DATA_FOLDER / f"{token}.json"
    if not path.is_file():
        abort(404)
    data = json.loads(path.read_text(encoding="utf-8"))
    pdf_bytes = build_batch_pdf_bytes(data["rows"])
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"batch_report_{token[:8]}.pdf",
    )


@app.route("/compare/uploads/<filename>")
def compare_uploads(filename):
    """Serve the two uploaded comparison images from uploads/compare/."""
    safe_name = resolve_compare_file(filename)
    if safe_name is None:
        abort(404)
    return send_from_directory(str(COMPARE_UPLOAD_FOLDER), safe_name)


@app.route("/api/ai_deepfake/<filename>")
def api_ai_deepfake(filename):
    """
    JSON for the result page: EfficientNet-B0 + optional face/Haar fallback (see deepfake_ai.py).
    Loaded asynchronously so the main /result page can show a spinner while inference runs.
    """
    safe_name = resolve_uploaded_file(filename)
    if safe_name is None:
        return jsonify({"ok": False, "error": "File not found."}), 404
    if not is_image_filename(safe_name):
        return jsonify({"ok": False, "error": "AI deepfake analysis is available only for JPG/PNG images."}), 400
    path = UPLOAD_FOLDER / safe_name
    try:
        result = analyze_image_deepfake(path)
    except Exception as e:
        return jsonify({"ok": False, "error": f"AI analysis crashed: {e}"}), 500
    return jsonify(result.to_json_dict())


@app.route("/result/<filename>")
def upload_result(filename):
    safe_name = resolve_uploaded_file(filename)
    if safe_name is None:
        abort(404)
    file_path = UPLOAD_FOLDER / safe_name
    is_image = is_image_filename(safe_name)
    ela_url = None
    advanced_tamper = None
    pillow_analysis = None
    pillow_error = None

    if is_image:
        ela_rel = ela_static_relative_path(safe_name)
        ela_path = STATIC_FOLDER / ela_rel
        ela_url = (
            url_for("static", filename=ela_rel) if generate_ela_png(file_path, ela_path) else None
        )
        # Histogram + regional noise + Canny edges (saved under static/tamper/)
        advanced_tamper = run_advanced_tampering_analysis(file_path, STATIC_FOLDER, safe_name)
        pillow_analysis, pillow_error = analyze_image_file(file_path)
    else:
        pillow_error = "Image-only checks were skipped because this upload is not JPG/JPEG/PNG."

    # raw_tags = ExifTool JSON object for intelligence checks (same run as rows)
    metadata_rows, metadata_error, raw_tags = extract_metadata(file_path)
    is_jpeg = safe_name.lower().endswith((".jpg", ".jpeg"))
    metadata_intel = analyze_metadata_intelligence(
        file_path, raw_tags, metadata_error, is_jpeg
    )
    appended_data = scan_appended_data(file_path)
    forensic = build_forensic_summary(
        metadata_rows=metadata_rows,
        metadata_error=metadata_error,
        pillow_analysis=pillow_analysis,
        pillow_error=pillow_error,
        appended_data=appended_data,
    )

    # Compute ELA score if image and verify magic bytes to log
    from ela import compute_ela_score
    from batch_analysis import verify_image_magic_bytes

    ela_score = 0
    magic_ok = True
    if is_image:
        magic_ok = verify_image_magic_bytes(file_path)
        computed = compute_ela_score(file_path)
        if computed is not None:
            ela_score = int(computed)
    else:
        if forensic.conclusion == "Possibly Tampered":
            ela_score = 70

    malware_detected = 0 if magic_ok else 1
    
    if not magic_ok:
        verdict_key = 'invalid'
    elif ela_score > 60 or forensic.conclusion == "Possibly Tampered":
        verdict_key = 'tampered'
    else:
        verdict_key = 'authentic'

    log_file_scan(safe_name, verdict_key, ela_score, malware_detected)

    return render_template(
        "result.html",
        filename=safe_name,
        is_image=is_image,
        ela_url=ela_url,
        advanced_tamper=advanced_tamper,
        appended_data=appended_data,
        pillow_analysis=pillow_analysis,
        pillow_error=pillow_error,
        metadata_rows=metadata_rows,
        metadata_error=metadata_error,
        metadata_intel=metadata_intel,
        forensic=forensic,
    )


@app.route("/uploads/<filename>")
def uploaded_image(filename):
    safe_name = resolve_uploaded_file(filename)
    if safe_name is None:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], safe_name)


@app.route("/download-report/<report_id>")
def download_report(report_id):
    """
    Generate and serve a dynamic PDF forensic report using ReportLab.
    Saves generated reports temporarily under the reports/ folder.
    """
    safe_name = resolve_uploaded_file(report_id)
    file_path = None
    
    if safe_name is not None:
        file_path = UPLOAD_FOLDER / safe_name
    else:
        # Try serving from QR upload directory
        safe_name = resolve_qr_file(report_id)
        if safe_name is not None:
            file_path = QR_UPLOAD_FOLDER / safe_name

    # Try matching database ID if not found by direct filename
    if file_path is None:
        try:
            db_id = int(report_id)
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT type, target FROM scans WHERE id = ?", (db_id,))
            row = cursor.fetchone()
            conn.close()
            if row:
                scan_type = row["type"]
                target = row["target"]
                if scan_type == 'file':
                    safe_name = resolve_uploaded_file(target)
                    if safe_name is not None:
                        file_path = UPLOAD_FOLDER / safe_name
                    else:
                        safe_name = resolve_qr_file(target)
                        if safe_name is not None:
                            file_path = QR_UPLOAD_FOLDER / safe_name
        except (ValueError, TypeError):
            pass

    if file_path is None or not file_path.is_file():
        flash("Forensic file not found or report could not be generated.", "error")
        return redirect(url_for("upload"))

    try:
        from report_generator import generate_forensic_pdf
        
        # Ensure temporary reports/ folder exists
        reports_dir = BASE_DIR / "reports"
        reports_dir.mkdir(exist_ok=True)
        
        # Determine clean stem filename (e.g., stripping existing extension to avoid double extensions like .jpg.pdf)
        clean_stem = Path(safe_name).stem
        report_file_name = f"forensic_report_{clean_stem}.pdf"
        report_path = reports_dir / report_file_name
        
        # Generate the PDF bytes dynamically using ReportLab
        pdf_bytes = generate_forensic_pdf(file_path, safe_name)
        
        # Save to temporary folder in a binary-safe format
        report_path.write_bytes(pdf_bytes)
        
        # Determine whether we view in tab or download
        action = request.args.get("action", "view")
        is_download = (action == "download")
        
        # Stream response safely back to browser as proper PDF
        return send_file(
            path_or_file=str(report_path),
            mimetype="application/pdf",
            as_attachment=is_download,
            download_name=f"Forensic_Report_{clean_stem}.pdf"
        )
    except Exception as e:
        flash(f"Failed to generate forensic report: {str(e)}", "error")
        # Attempt to redirect to result view as fallback
        if safe_name:
            return redirect(url_for("upload_result", filename=safe_name))
        return redirect(url_for("upload"))


@app.errorhandler(RequestEntityTooLarge)
def file_too_large(_error):
    flash(
        "Upload too large. Maximum total request size is 80 MB (batch) or try smaller files.",
        "error",
    )
    ref = request.referrer or ""
    if "/compare" in ref:
        return redirect(url_for("compare"))
    if "/batch" in ref:
        return redirect(url_for("batch"))
    if "/qr-scanner" in ref:
        return redirect(url_for("qr_scanner"))
    if "/url-scanner" in ref:
        return redirect(url_for("url_scanner"))
    return redirect(url_for("upload"))


@app.route("/dashboard")
def dashboard():
    """Render the Threat Intelligence Dashboard."""
    stats = get_dashboard_stats()
    return render_template("dashboard.html", stats=stats)



if __name__ == "__main__":
    init_db()
    app.run(debug=True, use_reloader=False)
