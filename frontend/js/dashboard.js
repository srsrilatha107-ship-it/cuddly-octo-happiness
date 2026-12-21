
const API = "http://127.0.0.1:5000";

async function loadDashboard() {
    try {
        // Get dashboard summary
        const response = await fetch(`${API}/api/dashboard`);

        if (!response.ok) {
            throw new Error("Unable to retrieve dashboard data");
        }

        const data = await response.json();

        // Display summary cards
        document.getElementById("summary-cards").innerHTML = `
            <div class="summary-card">
                <h3>Total Scans</h3>
                <p>${data.total_scans}</p>
            </div>

            <div class="summary-card">
                <h3>Total Findings</h3>
                <p>${data.total_findings}</p>
            </div>
        `;

        // Display severity counts
        document.getElementById("severity-results").innerHTML =
            data.severity_counts.map(item => `
                <div class="data-item">
                    <span class="severity ${item.severity}">
                        ${escapeHTML(item.severity)}
                    </span>
                    — ${item.count} findings
                </div>
            `).join("");

        // Display scanner counts
        document.getElementById("scanner-results").innerHTML =
            data.scanner_counts.map(item => `
                <div class="data-item">
                    ${escapeHTML(item.scanner)} — ${item.count} findings
                </div>
            `).join("");

        // Display recent scans
        document.getElementById("scan-history").innerHTML =
            data.recent_scans.map(scan => `
                <div class="data-item">
                    <strong>Scan #${scan.id}</strong>
                    — ${escapeHTML(scan.repository)}
                    <br>
                    Branch: ${escapeHTML(scan.branch || "Unknown")}
                    <br>
                    Date: ${escapeHTML(scan.created_at)}
                    <br>
                    <button onclick="loadFindings(${scan.id})">
                        View Findings
                    </button>
                </div>
            `).join("");

        // Automatically display the latest scan findings
        if (data.recent_scans.length > 0) {
            await loadFindings(data.recent_scans[0].id);
        } else {
            document.getElementById("findings-table").textContent =
                "No scan findings available.";
        }

    } catch (error) {
        console.error(error);
        document.getElementById("summary-cards").textContent =
            "Unable to connect to Flask API. Check whether Flask is running.";
    }
}

// Escape untrusted text before inserting it into HTML.
function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

// Retrieve individual findings
async function loadFindings(scanId) {
    try {
        const response = await fetch(
            `${API}/api/scans/${scanId}/findings`
        );

        if (!response.ok) {
            throw new Error("Unable to retrieve findings");
        }

        const data = await response.json();

        let html = `
            <p>Total findings: <strong>${data.total_findings}</strong></p>
            <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th>Scanner</th>
                        <th>Rule ID</th>
                        <th>Vulnerability</th>
                        <th>Severity</th>
                        <th>File</th>
                        <th>Line</th>
                    </tr>
                </thead>
                <tbody>
        `;

        data.findings.forEach(item => {
            html += `
                <tr>
                    <td>${escapeHTML(item.scanner)}</td>
                    <td>${escapeHTML(item.rule_id)}</td>
                    <td>${escapeHTML(item.vulnerability)}</td>
                    <td class="severity ${escapeHTML(item.severity)}">
                        ${escapeHTML(item.severity)}
                    </td>
                    <td>${escapeHTML(item.file)}</td>
                    <td>${escapeHTML(item.line)}</td>
                </tr>
            `;
        });

        html += `
                </tbody>
            </table>
            </div>
        `;

        document.getElementById("findings-table").innerHTML = html;

    } catch (error) {
        console.error(error);
        document.getElementById("findings-table").textContent =
            "Unable to load vulnerability findings.";
    }
}

// Load dashboard when page opens
document.addEventListener("DOMContentLoaded", loadDashboard);
