# Digital Forensics Tool 0.1

A Flask-based digital forensics and threat intelligence toolkit for analyzing suspicious files, images, URLs, QR codes, and email metadata in a single web application.

This project brings together image authenticity checks, hidden-data detection, metadata intelligence, URL phishing heuristics, QR-code extraction, deepfake-style AI screening, and automated forensic report generation into a unified academic research platform.

## Overview

The project is designed for digital investigation workflows and educational experimentation. It helps analyze whether an image appears tampered, whether a file has suspicious appended content, whether a URL is likely phishing-related, whether a QR code leads to a malicious link, and whether an email header has signs of spoofing or failed authentication.

The application is built in Python with Flask and integrates several forensic techniques:

- Error Level Analysis (ELA) for image authenticity checks
- Metadata extraction using ExifTool
- Hidden appended data scanning for suspicious payloads
- Image comparison and similarity analysis
- Tampering heuristics using noise, edges, and histogram cues
- URL phishing and scam indicators
- Email authentication and header risk review
- QR decoding and URL scan chaining
- Deepfake-oriented AI screening for images
- PDF report generation for investigations
- SQLite dashboard metrics for scan activity

## Features

### 1. Image Forensics

The app supports image file upload and analysis for JPEG and PNG files, including:

- ELA image generation
- Metadata inspection
- File magic-byte validation
- Suspicious appended data checks
- Tampering likelihood estimation
- Visual comparison between two images
- Similarity detection and diff output

### 2. Deepfake / AI Image Screening

The project includes an AI-assisted screening module with:

- EfficientNet-B0 embedding heuristics
- Face-crop analysis using OpenCV and texture-based cues
- Optional trained deepfake classifier support when a model file is placed in the `models/` directory
- Result output formatted for the web UI

> This module is intended for educational and experimental use. It is not a court-grade forensic detector and should not be treated as authoritative evidence.

### 3. URL and Phishing Analysis

The URL scanner reviews submitted links and flags suspicious patterns such as:

- Unencrypted HTTP use
- Long or obfuscated URLs
- Suspicious keywords like "login", "verify", "secure", "update", and "confirm"
- IP-based hostnames
- Domain intelligence checks
- Risk scoring and verdict classification

### 4. QR Scanner

The QR flow allows users to upload an image containing a QR code, decode the embedded payload, and then run a URL scan against the extracted link.

### 5. Email Header Analysis

The email analyzer ingests raw headers and checks for:

- SPF, DKIM, and DMARC indications
- Mismatch patterns
- Suspicious sender / routing behavior
- Authentication risk assessment

### 6. Batch Analysis

The batch workflow accepts multiple files and computes per-file results such as:

- MD5 hash
- File type validity
- ELA score
- Hidden data findings
- Metadata note
- Verdict classification
- PDF batch report export

### 7. Dashboard and Audit Logging

The app logs scans to SQLite and provides a dashboard summarizing:

- Suspicious URLs
- Malware detections
- High-risk files
- Recent activity

### 8. Forensic PDF Reporting

The tool can generate downloadable PDF reports for individual files and batch results, which helps when sharing investigation summaries.

## Technology Stack

- Python 3
- Flask
- SQLite
- Pillow
- OpenCV
- NumPy
- Matplotlib
- PyTorch / TorchVision
- ReportLab / FPDF2
- ExifTool integration

## Project Structure

```text
DigitalForensicsTool/
├── app.py                    # Flask application and route definitions
├── advanced_tampering.py     # Image tampering heuristics
├── batch_analysis.py         # Multi-file batch forensic checks
├── batch_report.py           # PDF report generation for batch results
├── database.py               # SQLite logging and dashboard queries
├── deepfake_ai.py            # AI / deepfake screening heuristics
├── domain_intelligence.py     # Domain metadata and risk extraction
├── ela.py                    # Error Level Analysis logic
├── email_header_analyzer.py  # Email header assessment
├── exiftool_metadata.py      # ExifTool integration
├── forensic_summary.py       # Consolidated forensic interpretation
├── hidden_data.py            # Appended data / hidden payload scanning
├── image_analysis.py         # Image processing checks
├── image_compare.py          # Image comparison and diff logic
├── metadata_intelligence.py  # Metadata interpretation layer
├── qr_decoder.py             # QR decoding logic
├── qr_scanner.py             # QR workflow orchestration
├── report_generator.py       # Forensic PDF generation
├── requirements.txt          # Python dependencies
├── url_features.py           # URL feature extraction
├── url_scanner.py            # URL phishing risk evaluator
├── train_url_model.py       # Optional phishing model training script
├── virustotal_scan.py       # Optional VT integration tools
├── EXIFTOOL.md              # ExifTool installation and setup help
├── models/                  # Model checkpoints / trained files
├── reports/                 # Generated PDF files
├── static/                  # CSS, images, ELA outputs, tampering plots
├── templates/               # Flask HTML templates
├── uploads/                 # Uploaded files for analysis
├── forensic_scans.db        # SQLite database
├── README.md                # Project documentation
└── .gitignore               # Git exclusions
```

## Prerequisites

Before running the project, ensure that the following are installed:

- Python 3.10 or newer
- pip
- Git
- ExifTool binary

### ExifTool Installation

ExifTool is required for metadata extraction and other imaging checks.

- Windows: install the ExifTool executable and ensure `exiftool.exe` is available on your PATH
- Or set the environment variable `EXIFTOOL_PATH` to the full path of the binary
- For detailed installation guidance, see [EXIFTOOL.md](EXIFTOOL.md)

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/Raani14/Digital-Forensics-Tool-0.1.git
cd Digital-Forensics-Tool-0.1
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux/macOS:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Install ExifTool

Make sure ExifTool is installed and reachable from the terminal.

```bash
exiftool -ver
```

If it is not in your PATH, set:

```bash
set EXIFTOOL_PATH=C:\path\to\exiftool.exe
```

or on macOS/Linux:

```bash
export EXIFTOOL_PATH="/path/to/exiftool"
```

## Running the Application

Start the Flask app:

```bash
python app.py
```

Then open the browser at:

```text
http://127.0.0.1:5000/
```

The app initializes the SQLite database automatically when launched.

## Main Routes

The application exposes these core interfaces:

- `/` — landing page / dashboard entry
- `/upload` — single file forensic analysis
- `/compare` — compare two images
- `/batch` — multi-file batch analysis
- `/url-scanner` — phishing-style URL analysis
- `/qr-scanner` — QR image decoding and URL review
- `/email-analyzer` — email headers evaluation
- `/dashboard` — threat-intelligence summary dashboard
- `/download-report/<report_id>` — generate forensic PDF

## Example Use Cases

- Investigate a suspicious image for metadata inconsistencies and tampering clues
- Detect whether a file has hidden or appended data
- Test whether a link appears phishing-related before opening it
- Scan a QR image from a flyer or social post
- Review email headers for spoofing or weak authentication controls
- Run a batch of suspicious images through a single workflow

## Limitations and Warning Notes

This project is primarily an academic and educational forensic tool. It has several important limitations:

- It should not be treated as definitive digital evidence in a legal or investigative setting
- Some AI-based indicators are heuristic and may produce false positives or false negatives
- ExifTool availability and environment configuration affect metadata extraction quality
- The project is designed for research and controlled testing environments

## Ethical and Responsible Use

Use this software only for lawful, ethical, and authorized forensic analysis. Do not scan or process data that you do not have permission to analyze.

## Contributing

Contributions are welcome. If you want to improve the codebase, add new forensics modules, or refine detection logic, open a pull request with a clear description of the changes.

## Notes on License

This repository does not currently include a visible license file. Before redistribution, commercial deployment, or public reuse, confirm the intended licensing terms for your environment.

## Project Goal

The project aims to bridge a gap in open-source digital forensics tooling by combining multiple analysis areas in one interface:

- image forensic analysis
- deepfake-style AI screening
- phishing URL detection
- email security review
- file integrity assessment
- automated forensic reporting

This makes it useful for research, academic demonstrations, and practical investigation workflows.
