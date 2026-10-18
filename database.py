import os
import sqlite3
from datetime import datetime

DATABASE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "forensic_scans.db")

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Create the scans table if it doesn't already exist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,          -- 'url' or 'file'
            target TEXT NOT NULL,        -- scanned URL or uploaded filename
            verdict TEXT NOT NULL,       -- 'safe', 'suspicious', 'phishing', 'authentic', 'tampered', 'invalid'
            risk_score INTEGER NOT NULL, -- 0-100 score
            malware_detected INTEGER DEFAULT 0, -- 0 or 1
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

def log_url_scan(url: str, verdict_key: str, risk_score: int):
    """Log a URL scan to the database, preventing immediate double-logs on page refreshes."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE type = 'url' AND target = ? AND timestamp >= datetime('now', '-10 seconds')
    """, (url,))
    if cursor.fetchone()[0] == 0:
        cursor.execute("""
            INSERT INTO scans (type, target, verdict, risk_score, malware_detected)
            VALUES (?, ?, ?, ?, ?)
        """, ("url", url, verdict_key, risk_score, 0))
        conn.commit()
    conn.close()

def log_file_scan(filename: str, verdict_key: str, risk_score: int, malware_detected: int):
    """Log a file scan to the database, preventing immediate double-logs on page refreshes."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE type = 'file' AND target = ? AND timestamp >= datetime('now', '-10 seconds')
    """, (filename,))
    if cursor.fetchone()[0] == 0:
        cursor.execute("""
            INSERT INTO scans (type, target, verdict, risk_score, malware_detected)
            VALUES (?, ?, ?, ?, ?)
        """, ("file", filename, verdict_key, risk_score, malware_detected))
        conn.commit()
    conn.close()

def get_dashboard_stats() -> dict:
    """Retrieve dynamic metrics from the database with fallback to 0."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Suspicious URLs Scanned (verdict is 'suspicious' or 'phishing')
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE type = 'url' AND verdict IN ('suspicious', 'phishing')
    """)
    suspicious_urls = cursor.fetchone()[0] or 0

    # 2. Malware Detections (malware_detected = 1)
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE type = 'file' AND malware_detected = 1
    """)
    malware_detections = cursor.fetchone()[0] or 0

    # 3. High-Risk Files (verdict is 'suspicious'/'tampered', ELA/tamper risk_score > 60, or malware_detected = 1)
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE type = 'file' AND (risk_score > 60 OR verdict IN ('suspicious', 'tampered') OR malware_detected = 1)
    """)
    high_risk_files = cursor.fetchone()[0] or 0

    # 4. Recent Analysis Activity (scans in the last 24 hours)
    cursor.execute("""
        SELECT COUNT(*) FROM scans 
        WHERE timestamp >= datetime('now', '-1 day')
    """)
    recent_activity = cursor.fetchone()[0] or 0

    conn.close()

    return {
        "suspicious_urls": suspicious_urls,
        "malware_detections": malware_detections,
        "high_risk_files": high_risk_files,
        "recent_activity": recent_activity
    }
