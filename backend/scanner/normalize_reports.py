
import json
import os


def normalize_bandit(report_path):
    findings = []

    if not os.path.exists(report_path):
        return findings

    with open(report_path, "r", encoding="utf-8") as file:
        report = json.load(file)

    for issue in report.get("results", []):
        findings.append({
            "scanner": "Bandit",
            "rule_id": issue.get("test_id"),
            "message": issue.get("issue_text"),
            "severity": issue.get("issue_severity"),
            "confidence": issue.get("issue_confidence"),
            "file": issue.get("filename"),
            "line": issue.get("line_number")
        })

    return findings


def normalize_semgrep(report_path):
    findings = []

    if not os.path.exists(report_path):
        return findings

    with open(report_path, "r", encoding="utf-8") as file:
        report = json.load(file)

    for issue in report.get("results", []):
        extra = issue.get("extra", {})

        findings.append({
            "scanner": "Semgrep",
            "rule_id": issue.get("check_id"),
            "message": extra.get("message"),
            "severity": extra.get("severity", "UNKNOWN"),
            "confidence": extra.get("metadata", {}).get(
                "confidence", "UNKNOWN"
            ),
            "file": issue.get("path"),
            "line": issue.get("start", {}).get("line")
        })

    return findings


def main():
    bandit_file = "bandit-report.json"
    semgrep_file = "semgrep-report.json"

    all_findings = []

    all_findings.extend(normalize_bandit(bandit_file))
    all_findings.extend(normalize_semgrep(semgrep_file))

    output = {
        "total_findings": len(all_findings),
        "findings": all_findings
    }

    with open("consolidated-report.json", "w", encoding="utf-8") as file:
        json.dump(output, file, indent=4)

    print("Bandit and Semgrep reports combined successfully!")
    print("Total findings:", len(all_findings))


if __name__ == "__main__":
    main()
