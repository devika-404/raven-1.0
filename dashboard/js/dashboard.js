
const API_BASE_URL = "http://127.0.0.1:8000";

document.addEventListener("DOMContentLoaded", loadDashboard);

async function loadDashboard() {
    const token = sessionStorage.getItem("raven_token");

    if (!token) {
        window.location.href = "login.html";
        return;
    }

    try {
        const response = await fetch(`${API_BASE_URL}/api/dashboard/stats`, {
            method: "GET",
            headers: {
                "Authorization": `Bearer ${token}`
            }
        });

        if (response.status === 401) {
            sessionStorage.removeItem("raven_token");
            window.location.href = "login.html";
            return;
        }

        if (!response.ok) {
            throw new Error("Unable to load dashboard statistics.");
        }

        const data = await response.json();

        updateDashboard(data);

    } catch (error) {
        console.error("Dashboard error:", error);
    }
}

function updateDashboard(data) {
    // Update statistics only when the matching HTML elements exist.
    updateElement("totalScans", data.total_scans);
    updateElement("totalThreats", data.total_threats);
    updateElement("highRiskScans", data.high_risk_scans);
    updateElement("blockedWebsites", data.blocked_websites);

    // Display recent scan records.
    const tableBody = document.getElementById("recentScansBody");

    if (tableBody) {
        tableBody.innerHTML = "";

        if (!data.recent_scans || data.recent_scans.length === 0) {
            tableBody.innerHTML = `
                <tr>
                    <td colspan="5">No scans available yet.</td>
                </tr>
            `;
            return;
        }

        data.recent_scans.forEach(scan => {
            const row = document.createElement("tr");

            const values = [
                scan.website_url,
                scan.risk_level,
                scan.risk_score,
                scan.status,
                scan.scanned_at
                    ? new Date(scan.scanned_at).toLocaleString()
                    : "N/A"
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "N/A";
                row.appendChild(cell);
            });

            tableBody.appendChild(row);
        });
    }
}

function updateElement(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value ?? 0;
    }
}
