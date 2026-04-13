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

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
COMPARE_UPLOAD_FOLDER = UPLOAD_FOLDER / "compare"
BATCH_UPLOAD_FOLDER = UPLOAD_FOLDER / "batch_uploads"
BATCH_DATA_FOLDER = UPLOAD_FOLDER / "batch_data"
STATIC_FOLDER = BASE_DIR / "static"
# Only these extensions (lowercase) are accepted
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-change-in-production")
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
# Higher limit so multiple images can be posted in one batch (single file upload still allowed)
app.config["MAX_CONTENT_LENGTH"] = 80 * 1024 * 1024  # 80 MB

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
COMPARE_UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
BATCH_UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
BATCH_DATA_FOLDER.mkdir(parents=True, exist_ok=True)
(STATIC_FOLDER / "compare").mkdir(parents=True, exist_ok=True)


def allowed_file(filename: str) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def resolve_uploaded_file(filename: str) -> str | None:
    """
    If filename refers to a real file in uploads/ with an allowed extension,
    return the safe name we use on disk. Otherwise return None.
    """
    if not filename:
        return None
    safe_name = secure_filename(filename)
    if not allowed_file(safe_name):
        return None
    path = UPLOAD_FOLDER / safe_name
    if not path.is_file():
        return None
    return safe_name


def resolve_compare_file(filename: str) -> str | None:
    """Validate a file under uploads/compare/ (allowed image extension, exists)."""
    if not filename:
        return None
    safe_name = secure_filename(filename)
    if not allowed_file(safe_name):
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


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        if "file" not in request.files:
            flash("Something went wrong: no file was sent. Please try again.", "error")
            return redirect(url_for("upload"))

        file = request.files["file"]

        if file.filename is None or file.filename.strip() == "":
            flash("No file selected. Choose a JPG or PNG image first.", "error")
            return redirect(url_for("upload"))

        if not allowed_file(file.filename):
            flash(
                "Wrong file type. Only JPG, JPEG, and PNG images are allowed.",
                "error",
            )
            return redirect(url_for("upload"))

        safe_name = secure_filename(file.filename)
        if not safe_name:
            flash("Invalid file name. Please rename your image and try again.", "error")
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

        if not allowed_file(f1.filename) or not allowed_file(f2.filename):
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
            flash("Please choose at least one JPG or PNG image.", "error")
            return redirect(url_for("batch"))

        token = secrets.token_hex(16)
        rows: list[dict] = []

        for idx, f in enumerate(valid_items):
            if not allowed_file(f.filename):
                safe_disp = secure_filename(f.filename) or f"file_{idx + 1}"
                rows.append(
                    {
                        "filename": safe_disp,
                        "md5": "",
                        "file_type_valid": False,
                        "ela_score": None,
                        "hidden_data_yes": False,
                        "verdict": "Skipped (not JPG/PNG)",
                        "row_class": "invalid",
                        "metadata_note": "—",
                    }
                )
                continue

            orig_safe = secure_filename(f.filename)
            if not orig_safe:
                orig_safe = f"image_{idx + 1}.png"
            disk_name = secure_filename(f"{token}_{idx}_{orig_safe}")
            save_path = BATCH_UPLOAD_FOLDER / disk_name
            f.save(save_path)
            rows.append(analyze_batch_file(save_path, orig_safe))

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
    ela_rel = ela_static_relative_path(safe_name)
    ela_path = STATIC_FOLDER / ela_rel
    ela_url = (
        url_for("static", filename=ela_rel) if generate_ela_png(file_path, ela_path) else None
    )

    # Histogram + regional noise + Canny edges (saved under static/tamper/)
    advanced_tamper = run_advanced_tampering_analysis(file_path, STATIC_FOLDER, safe_name)

    pillow_analysis, pillow_error = analyze_image_file(file_path)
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
    return render_template(
        "result.html",
        filename=safe_name,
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
    return redirect(url_for("upload"))


if __name__ == "__main__":
    app.run(debug=True)
