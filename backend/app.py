
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import sqlite3
import os
import hmac
from pathlib import Path
import json
import urllib.request
import urllib.error

# ========================================
# APPLICATION CONFIGURATION
# ========================================

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

app = Flask(__name__)
CORS(app)

# Database location
DB_PATH = Path(
    os.environ.get(
        "DEVSECOPS_DB_PATH",
        str(BASE_DIR / "database" / "scan_results.db")
    )
)


# ========================================
# DATABASE INITIALIZATION
# ========================================

def initialize_database():

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository TEXT NOT NULL,
            branch TEXT,
            commit_sha TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            scanner TEXT,
            rule_id TEXT,
            vulnerability TEXT,
            severity TEXT,
            confidence TEXT,
            file TEXT,
            line INTEGER,
            FOREIGN KEY(scan_id) REFERENCES scan_runs(id)
        )
    """)

    connection.commit()
    connection.close()


# ========================================
# FRONTEND ROUTES
# ========================================

# Display dashboard homepage
@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


# Serve CSS files
@app.route("/css/<path:filename>")
def serve_css(filename):
    return send_from_directory(FRONTEND_DIR / "css", filename)


# Serve JavaScript files
@app.route("/js/<path:filename>")
def serve_js(filename):
    return send_from_directory(FRONTEND_DIR / "js", filename)


# ========================================
# HEALTH CHECK
# ========================================

@app.route("/health")
def health():
    return jsonify({"status": "healthy"})


# ========================================
# RECEIVE SECURITY SCAN RESULTS
# ========================================

@app.route("/api/scan-results", methods=["POST"])
def receive_scan_results():

    expected_token = os.environ.get("DEVSECOPS_API_TOKEN", "")
    auth_header = request.headers.get("Authorization", "")
    received_token = auth_header.removeprefix("Bearer ").strip()

    if not expected_token or not hmac.compare_digest(
        received_token, expected_token
    ):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    repository = data.get("repository")
    branch = data.get("branch")
    commit_sha = data.get("commit_sha")
    findings = data.get("findings")

    if not repository or not isinstance(findings, list):
        return jsonify({
            "error": "Repository and findings are required"
        }), 400

    if len(findings) > 10000:
        return jsonify({"error": "Too many findings"}), 413

    for finding in findings:
        if not isinstance(finding, dict):
            return jsonify({"error": "Invalid finding format"}), 400

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO scan_runs
            (repository, branch, commit_sha)
            VALUES (?, ?, ?)
        """, (repository, branch, commit_sha))

        scan_id = cursor.lastrowid

        for finding in findings:
            cursor.execute("""
                INSERT INTO findings
                (scan_id, scanner, rule_id, vulnerability,
                 severity, confidence, file, line)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                finding.get("scanner"),
                finding.get("rule_id"),
                finding.get("message"),
                finding.get("severity"),
                finding.get("confidence"),
                finding.get("file"),
                finding.get("line")
            ))

        connection.commit()

        return jsonify({
            "status": "success",
            "message": "Security scan results received",
            "scan_id": scan_id,
            "findings_saved": len(findings)
        }), 201

    except Exception:
        connection.rollback()
        return jsonify({"error": "Failed to save scan results"}), 500

    finally:
        connection.close()


# ========================================
# DASHBOARD DATA API
# ========================================

@app.route("/api/dashboard", methods=["GET"])
def dashboard_data():

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    try:
        total_scans = connection.execute(
            "SELECT COUNT(*) FROM scan_runs"
        ).fetchone()[0]

        total_findings = connection.execute(
            "SELECT COUNT(*) FROM findings"
        ).fetchone()[0]

        severity_counts = connection.execute("""
            SELECT severity, COUNT(*) AS count
            FROM findings
            GROUP BY severity
        """).fetchall()

        scanner_counts = connection.execute("""
            SELECT scanner, COUNT(*) AS count
            FROM findings
            GROUP BY scanner
        """).fetchall()

        recent_scans = connection.execute("""
            SELECT id, repository, branch, commit_sha, created_at
            FROM scan_runs
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        return jsonify({
            "total_scans": total_scans,
            "total_findings": total_findings,
            "severity_counts": [
                dict(row) for row in severity_counts
            ],
            "scanner_counts": [
                dict(row) for row in scanner_counts
            ],
            "recent_scans": [
                dict(row) for row in recent_scans
            ]
        })

    finally:
        connection.close()


# ========================================
# INDIVIDUAL SCAN FINDINGS API
# ========================================

@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
def get_scan_findings(scan_id):

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    try:
        findings = connection.execute("""
            SELECT *
            FROM findings
            WHERE scan_id = ?
            ORDER BY
                CASE severity
                    WHEN 'HIGH' THEN 1
                    WHEN 'ERROR' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'WARNING' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END
        """, (scan_id,)).fetchall()

        return jsonify({
            "scan_id": scan_id,
            "total_findings": len(findings),
            "findings": [dict(row) for row in findings]
        })

    finally:
        connection.close()


# ========================================
# TRIGGER GITHUB ACTIONS RESCAN
# ========================================

@app.route("/api/rescan", methods=["POST"])
def trigger_rescan():

    # Verify dashboard authorization key
    expected_key = os.environ.get("DEVSECOPS_TRIGGER_KEY", "")
    received_key = request.headers.get("X-Trigger-Key", "")

    if not expected_key or not hmac.compare_digest(
        received_key, expected_key
    ):
        return jsonify({"error": "Unauthorized request"}), 401

    # GitHub configuration
    github_token = os.environ.get("GITHUB_TOKEN", "")

    if not github_token:
        return jsonify({"error": "GitHub token not configured"}), 500

    owner = "srsrilatha107-ship-it"
    repo = "devsecops-test-repo"
    workflow = "security-scan.yml"

    github_url = (
        f"https://api.github.com/repos/{owner}/{repo}"
        f"/actions/workflows/{workflow}/dispatches"
    )

    payload = json.dumps({
        "ref": "main"
    }).encode("utf-8")

    github_request = urllib.request.Request(
        github_url,
        data=payload,
        headers={
            "Authorization": f"Bearer {github_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            github_request, timeout=20
        ) as response:

            return jsonify({
                "status": "success",
                "message": "Security rescan workflow triggered"
            }), 200

    except urllib.error.HTTPError as error:

        return jsonify({
            "error": "GitHub rejected the workflow request",
            "github_status": error.code
        }), 502

    except urllib.error.URLError:

        return jsonify({
            "error": "Unable to connect to GitHub"
        }), 502

# ========================================
# INITIALIZE AND RUN
# ========================================

initialize_database()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False,
        use_reloader=False
    )
