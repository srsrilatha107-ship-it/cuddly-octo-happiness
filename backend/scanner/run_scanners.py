
import os
import sys
import json
import subprocess
import requests
from pathlib import Path

API_URL = os.environ.get(
    "DEVSECOPS_API_URL",
    "http://127.0.0.1:5000/api/scan-results"
)


def run_bandit(target):
    print("\nStarting Bandit scan...")

    command = [
        "bandit",
        "-r", str(target),
        "-f", "json",
        "-x", ".git,venv,.venv,__pycache__"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=300
    )

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(
            "Could not read Bandit JSON output: " + result.stderr
        )

    findings = []

    for item in report.get("results", []):
        findings.append({
            "scanner": "Bandit",
            "rule_id": item.get("test_id"),
            "message": item.get("issue_text"),
            "severity": item.get("issue_severity"),
            "confidence": item.get("issue_confidence"),
            "file": item.get("filename"),
            "line": item.get("line_number")
        })

    print("Bandit findings:", len(findings))
    return findings


def run_semgrep(target):
    print("\nStarting Semgrep scan...")

    command = [
        "semgrep", "scan",
        "--config", "auto",
        "--json",
        "--exclude", ".git",
        "--exclude", "venv",
        "--exclude", ".venv",
        "--exclude", "__pycache__",
        str(target)
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=600
    )

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(
            "Could not read Semgrep JSON output: " + result.stderr
        )

    findings = []

    for item in report.get("results", []):
        extra = item.get("extra", {})

        findings.append({
            "scanner": "Semgrep",
            "rule_id": item.get("check_id"),
            "message": extra.get("message"),
            "severity": extra.get("severity", "UNKNOWN"),
            "confidence": "UNKNOWN",
            "file": item.get("path"),
            "line": item.get("start", {}).get("line")
        })

    print("Semgrep findings:", len(findings))
    return findings


def send_results(findings, target):

    token = os.environ.get("DEVSECOPS_API_TOKEN")

    if not token:
        raise RuntimeError("API token is not configured.")

    payload = {
        "repository": target.name,
        "branch": os.environ.get("GITHUB_REF_NAME", "local"),
        "commit_sha": os.environ.get("GITHUB_SHA", "local-test"),
        "findings": findings
    }

    print("\nSending findings to Flask backend...")

    response = requests.post(
        API_URL,
        json=payload,
        headers={
            "Authorization": f"Bearer {token}"
        },
        timeout=60
    )

    if response.status_code != 201:
        raise RuntimeError(
            f"API error {response.status_code}: {response.text}"
        )

    print("\nScan results successfully stored!")
    print(response.json())


def main():

    if len(sys.argv) < 2:
        print(
            "Usage: python backend/scanner/run_scanners.py "
            "<repository_path>"
        )
        return

    target = Path(sys.argv[1]).resolve()

    if not target.exists() or not target.is_dir():
        print("Error: Repository folder does not exist.")
        return

    print("Repository:", target)

    # Run both scanners
    bandit_findings = run_bandit(target)
    semgrep_findings = run_semgrep(target)

    # Combine real scanner findings
    all_findings = bandit_findings + semgrep_findings

    print("\nTotal scanner findings:", len(all_findings))

    # Send findings to Flask
    send_results(all_findings, target)


if __name__ == "__main__":
    main()
