
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
import hmac
import json
import urllib.request
import urllib.error
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

# ========================================
# APPLICATION CONFIGURATION
# ========================================

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

app = Flask(__name__)
CORS(app)


# ========================================
# POSTGRESQL DATABASE CONNECTION
# ========================================

def get_db_connection():

    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL is not configured")

    return psycopg.connect(
        database_url,
        row_factory=dict_row,
        sslmode="require"
    )


# ========================================
# DATABASE INITIALIZATION
# ========================================

def initialize_database():

    with get_db_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_runs (
                id BIGSERIAL PRIMARY KEY,
                repository TEXT NOT NULL,
                branch TEXT,
                commit_sha TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id BIGSERIAL PRIMARY KEY,
                scan_id BIGINT REFERENCES scan_runs(id)
                    ON DELETE CASCADE,
                scanner TEXT,
                rule_id TEXT,
                vulnerability TEXT,
                severity TEXT,
                confidence TEXT,
                file TEXT,
                line INTEGER
            )
        """)


# ========================================
# FRONTEND ROUTES
# ========================================

@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/css/<path:filename>")
def serve_css(filename):
    return send_from_directory(FRONTEND_DIR / "css", filename)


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

    try:
        with get_db_connection() as connection:

            with connection.cursor() as cursor:

                cursor.execute("""
                    INSERT INTO scan_runs
                    (repository, branch, commit_sha)
                    VALUES (%s, %s, %s)
                    RETURNING id
                """, (repository, branch, commit_sha))

                scan_id = cursor.fetchone()["id"]

                for finding in findings:

                    cursor.execute("""
                        INSERT INTO findings
                        (scan_id, scanner, rule_id, vulnerability,
                         severity, confidence, file, line)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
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

        return jsonify({
            "status": "success",
            "message": "Security scan results received",
            "scan_id": scan_id,
            "findings_saved": len(findings)
        }), 201

    except Exception:
        app.logger.exception("Failed to save scan results")
        return jsonify({
            "error": "Failed to save scan results"
        }), 500


# ========================================
# DASHBOARD DATA API
# ========================================

@app.route("/api/dashboard", methods=["GET"])
def dashboard_data():

    try:
        with get_db_connection() as connection:

            total_scans = connection.execute("""
                SELECT COUNT(*) AS total
                FROM scan_runs
            """).fetchone()["total"]

            total_findings = connection.execute("""
                SELECT COUNT(*) AS total
                FROM findings
            """).fetchone()["total"]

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
                "severity_counts": severity_counts,
                "scanner_counts": scanner_counts,
                "recent_scans": recent_scans
            })

    except Exception:
        app.logger.exception("Dashboard data retrieval failed")
        return jsonify({
            "error": "Unable to retrieve dashboard data"
        }), 500


# ========================================
# INDIVIDUAL SCAN FINDINGS API
# ========================================

@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
def get_scan_findings(scan_id):

    try:
        with get_db_connection() as connection:

            findings = connection.execute("""
                SELECT *
                FROM findings
                WHERE scan_id = %s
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
                "findings": findings
            })

    except Exception:
        app.logger.exception("Findings retrieval failed")
        return jsonify({
            "error": "Unable to retrieve scan findings"
        }), 500


# ========================================
# TRIGGER GITHUB ACTIONS RESCAN
# ========================================

@app.route("/api/rescan", methods=["POST"])
def trigger_rescan():

    expected_key = os.environ.get("DEVSECOPS_TRIGGER_KEY", "")
    received_key = request.headers.get("X-Trigger-Key", "")

    if not expected_key or not hmac.compare_digest(
        received_key, expected_key
    ):
        return jsonify({"error": "Unauthorized request"}), 401

    github_token = os.environ.get("GITHUB_TOKEN", "")

    if not github_token:
        return jsonify({
            "error": "GitHub token not configured"
        }), 500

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
        ):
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
