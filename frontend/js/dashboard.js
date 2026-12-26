
const API = "https://cuddly-octo-happiness.onrender.com";

// ========================================
// 1. FETCH DASHBOARD DATA
// ========================================

async function fetchDashboardData() {
    const response = await fetch(`${API}/api/dashboard`);

    if (!response.ok) {
        throw new Error("Unable to retrieve dashboard data");
    }

    return await response.json();
}


// ========================================
// 2. LOAD DASHBOARD
// ========================================

async function loadDashboard() {
    try {
        const data = await fetchDashboardData();

        // Summary cards
        document.getElementById("summary-cards").innerHTML = `
            <div class="summary-card">
                <h3>Total Scans</h3>
                <p>${Number(data.total_scans)}</p>
            </div>

            <div class="summary-card">
                <h3>Total Findings</h3>
                <p>${Number(data.total_findings)}</p>
            </div>
        `;

        // Severity counts
        document.getElementById("severity-results").innerHTML =
            data.severity_counts.map(item => `
                <div class="data-item">
                    <span class="severity ${escapeHTML(item.severity)}">
                        ${escapeHTML(item.severity)}
                    </span>
                    — ${Number(item.count)} findings
                </div>
            `).join("");

        // Scanner counts
        document.getElementById("scanner-results").innerHTML =
            data.scanner_counts.map(item => `
                <div class="data-item">
                    ${escapeHTML(item.scanner)}
                    — ${Number(item.count)} findings
                </div>
            `).join("");

        // Scan history
        document.getElementById("scan-history").innerHTML =
            data.recent_scans.map(scan => `
                <div class="data-item">
                    <strong>Scan #${Number(scan.id)}</strong>
                    — ${escapeHTML(scan.repository)}

                    <br>
                    Branch: ${escapeHTML(scan.branch || "Unknown")}

                    <br>
                    Date: ${escapeHTML(scan.created_at)}

                    <br><br>

                    <button
                        type="button"
                        class="view-findings-button"
                        data-scan-id="${Number(scan.id)}">
                        View Findings
                    </button>
                </div>
            `).join("");

        // Automatically display latest scan
        if (data.recent_scans.length > 0) {
            await loadFindings(data.recent_scans[0].id);
        } else {
            document.getElementById("findings-table").textContent =
                "No scan findings available.";

            document.getElementById("developer-suggestions").innerHTML = "";
        }

        return data;

    } catch (error) {
        console.error(error);

        document.getElementById("summary-cards").textContent =
            "Unable to connect to Flask API. Check whether the backend is running.";

        return null;
    }
}


// ========================================
// 3. ESCAPE HTML
// ========================================

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}


// ========================================
// 4. SHORT RULE IDS
// ========================================

function getShortRuleId(ruleId) {

    const shortIds = {
        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true":
            "SHELL_TRUE",

        "python.lang.security.audit.md5-used-as-password.md5-used-as-password":
            "MD5_PASSWORD",

        "python.lang.security.deserialization.pickle.avoid-pickle":
            "PICKLE_DESER"
    };

    return shortIds[ruleId] || ruleId || "N/A";
}


// ========================================
// 5. SHORT VULNERABILITY DESCRIPTIONS
// ========================================

function getShortDescription(ruleId, message) {

    const descriptions = {
        "B324": "Weak MD5 hashing",
        "B602": "Unsafe shell execution",
        "B301": "Unsafe pickle deserialization",
        "B404": "Risky subprocess module",
        "B403": "Risky pickle module",
        "B105": "Hardcoded password",

        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true":
            "Shell injection risk",

        "python.lang.security.audit.md5-used-as-password.md5-used-as-password":
            "Weak password hashing",

        "python.lang.security.deserialization.pickle.avoid-pickle":
            "Unsafe deserialization"
    };

    if (descriptions[ruleId]) {
        return descriptions[ruleId];
    }

    const text = String(message || "Security issue detected");

    return text.length > 65
        ? text.substring(0, 65) + "..."
        : text;
}


// ========================================
// 6. DEVELOPER SUGGESTIONS
// ========================================

function getDeveloperSuggestion(ruleId) {

    const suggestions = {

        "B324":
            "Replace MD5 with a secure password-hashing algorithm such as Argon2, bcrypt or scrypt.",

        "B602":
            "Avoid shell=True. Use shell=False and pass commands as a list of arguments.",

        "B301":
            "Avoid loading untrusted pickle data. Prefer safer data formats such as JSON.",

        "B404":
            "Review subprocess usage and remove unnecessary imports where possible.",

        "B403":
            "Avoid using pickle with untrusted data. Prefer safer alternatives such as JSON.",

        "B105":
            "Remove hardcoded passwords. Store credentials using environment variables or a secrets manager.",

        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true":
            "Avoid shell=True. Use subprocess with shell=False and a list of arguments.",

        "python.lang.security.audit.md5-used-as-password.md5-used-as-password":
            "Do not use MD5 for password hashing. Use Argon2, bcrypt or scrypt.",

        "python.lang.security.deserialization.pickle.avoid-pickle":
            "Avoid deserializing untrusted pickle data. Use a safer data format such as JSON."
    };

    return suggestions[ruleId] ||
        "Review the affected code and follow secure coding practices for this vulnerability.";
}


// ========================================
// 7. LOAD VULNERABILITY FINDINGS
// ========================================

async function loadFindings(scanId) {

    const findingsTable = document.getElementById("findings-table");
    const suggestionsContainer = document.getElementById("developer-suggestions");

    try {
        findingsTable.textContent = `Loading findings for Scan #${scanId}...`;
        suggestionsContainer.innerHTML = "";

        const response = await fetch(
            `${API}/api/scans/${encodeURIComponent(scanId)}/findings`
        );

        if (!response.ok) {
            throw new Error("Unable to retrieve findings");
        }

        const data = await response.json();

        // Vulnerability table
        let html = `
            <p class="findings-count">
                Total findings:
                <strong>${Number(data.total_findings)}</strong>
            </p>

            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Scanner</th>
                            <th>Rule ID</th>
                            <th>Vulnerability</th>
                            <th>Severity</th>
                            <th>File</th>
                            <th>Line Number</th>
                            <th>Details</th>
                        </tr>
                    </thead>

                    <tbody>
        `;

        data.findings.forEach(item => {

            const shortDescription = getShortDescription(
                item.rule_id,
                item.vulnerability
            );

            const shortRuleId = getShortRuleId(item.rule_id);

            html += `
                <tr>
                    <td>${escapeHTML(item.scanner)}</td>

                    <td>${escapeHTML(shortRuleId)}</td>

                    <td>${escapeHTML(shortDescription)}</td>

                    <td>
                        <span class="severity ${escapeHTML(item.severity)}">
                            ${escapeHTML(item.severity)}
                        </span>
                    </td>

                    <td>${escapeHTML(item.file)}</td>

                    <td>${escapeHTML(item.line)}</td>

                    <td>
                        <details class="finding-details">
                            <summary>View Details</summary>

                            <div class="details-content">
                                ${escapeHTML(item.vulnerability)}
                            </div>
                        </details>
                    </td>
                </tr>
            `;
        });

        html += `
                    </tbody>
                </table>
            </div>
        `;

        findingsTable.innerHTML = html;

        // Developer suggestions
        let suggestionsHTML = "";

        data.findings.forEach(item => {

            const shortDescription = getShortDescription(
                item.rule_id,
                item.vulnerability
            );

            const suggestion = getDeveloperSuggestion(item.rule_id);

            suggestionsHTML += `
                <div class="suggestion-card">

                    <h3>${escapeHTML(shortDescription)}</h3>

                    <p>
                        <strong>File:</strong>
                        ${escapeHTML(item.file)}
                    </p>

                    <p>
                        <strong>Line Number:</strong>
                        ${escapeHTML(item.line)}
                    </p>

                    <p>
                        <strong>Severity:</strong>
                        ${escapeHTML(item.severity)}
                    </p>

                    <p>
                        <strong>Recommendation:</strong>
                        ${escapeHTML(suggestion)}
                    </p>

                </div>
            `;
        });

        suggestionsContainer.innerHTML =
            suggestionsHTML || "No developer suggestions available.";

    } catch (error) {

        console.error("Error loading findings:", error);

        findingsTable.textContent =
            "Unable to load vulnerability findings.";

        suggestionsContainer.textContent =
            "Unable to load developer suggestions.";
    }
}


// ========================================
// 8. WAIT FUNCTION
// ========================================

function wait(milliseconds) {
    return new Promise(resolve => setTimeout(resolve, milliseconds));
}


// ========================================
// 9. AUTOMATIC SCAN STATUS CHECKING
// ========================================

async function waitForNewScan(previousScanId) {

    const maxAttempts = 60;
    const interval = 5000;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {

        await wait(interval);

        try {
            const data = await fetchDashboardData();

            const latestScan = data.recent_scans.length > 0
                ? data.recent_scans[0]
                : null;

            if (
                latestScan &&
                Number(latestScan.id) > Number(previousScanId)
            ) {
                // New scan received and saved
                await loadDashboard();

                return true;
            }

        } catch (error) {
            console.error("Waiting for scan results:", error);
        }

        const status = document.getElementById("scan-status");

        if (status) {
            status.textContent =
                `Scan is running... Checking results (${attempt}/${maxAttempts})`;
        }
    }

    return false;
}


// ========================================
// 10. TRIGGER RESCAN
// ========================================

async function triggerRescan() {

    const keyInput = document.getElementById("trigger-key");
    const status = document.getElementById("scan-status");
    const button = document.getElementById("rescan-button");

    const key = keyInput.value.trim();

    if (!key) {
        status.textContent = "Please enter the rescan access key.";
        return;
    }

    button.disabled = true;
    status.textContent = "Preparing security scan...";

    try {

        // Get the latest scan ID before triggering
        const previousData = await fetchDashboardData();

        const previousScanId =
            previousData.recent_scans.length > 0
                ? Number(previousData.recent_scans[0].id)
                : 0;

        // Trigger GitHub Actions
        status.textContent = "Requesting security scan...";

        const response = await fetch(`${API}/api/rescan`, {
            method: "POST",
            headers: {
                "X-Trigger-Key": key
            }
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Unable to trigger scan.");
        }

        keyInput.value = "";

        status.textContent =
            "Scan triggered successfully! Waiting for GitHub Actions to finish...";

        // Automatically wait for the new scan
        const completed = await waitForNewScan(previousScanId);

        if (completed) {

            status.textContent =
                "Security scan completed! Dashboard updated with the latest results.";

        } else {

            status.textContent =
                "The scan has not appeared yet. Check GitHub Actions and refresh the dashboard later.";
        }

    } catch (error) {

        console.error(error);
        status.textContent = error.message;

    } finally {

        button.disabled = false;
    }
}


// ========================================
// 11. LOAD DASHBOARD AND REGISTER EVENTS
// ========================================

document.addEventListener("DOMContentLoaded", () => {

    // Load dashboard initially
    loadDashboard();

    // View Findings button event delegation
    const scanHistory = document.getElementById("scan-history");

    if (scanHistory) {

        scanHistory.addEventListener("click", (event) => {

            const button = event.target.closest(".view-findings-button");

            if (!button) {
                return;
            }

            const scanId = button.dataset.scanId;

            if (scanId) {
                loadFindings(scanId);
            }
        });
    }

    // Rescan button
    const button = document.getElementById("rescan-button");

    if (button) {
        button.addEventListener("click", triggerRescan);
    }
});
