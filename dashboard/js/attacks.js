
const ATTACKS_API_BASE_URL = "http://127.0.0.1:8000";

document.addEventListener("DOMContentLoaded", loadAttackCentre);

async function loadAttackCentre() {
    const token = sessionStorage.getItem("raven_token");

    if (!token) {
        window.location.replace("../login.html");
        return;
    }

    try {
        const headers = {
            "Authorization": `Bearer ${token}`
        };

        const [summaryResponse, detectionsResponse] =
            await Promise.all([
                fetch(`${ATTACKS_API_BASE_URL}/api/attacks/summary`, {
                    headers
                }),
                fetch(`${ATTACKS_API_BASE_URL}/api/attacks/detections`, {
                    headers
                })
            ]);

        if (
            summaryResponse.status === 401 ||
            detectionsResponse.status === 401
        ) {
            sessionStorage.removeItem("raven_token");
            window.location.replace("../login.html");
            return;
        }

        if (!summaryResponse.ok || !detectionsResponse.ok) {
            throw new Error("Unable to load attack detection data.");
        }

        const summary = await summaryResponse.json();
        const detectionData = await detectionsResponse.json();

        displaySummary(summary);
        displayCategories(summary.category_counts);
        displayDetections(detectionData.detections);

    } catch (error) {
        console.error("RAVEN Attack Detection Error:", error);
        showError("Unable to load attack detection data. Check the backend connection.");
    }
}

function displaySummary(data) {
    setText("totalDetections", data.total_detections);
    setText("highRiskCount", data.risk_levels.High);
    setText("mediumRiskCount", data.risk_levels.Medium);
    setText("scansAnalyzed", data.total_scans_analyzed);
}

function displayCategories(categoryCounts) {
    const container = document.getElementById("category-list");

    if (!container) return;

    container.innerHTML = "";

    Object.entries(categoryCounts).forEach(([category, count]) => {
        const row = document.createElement("div");
        row.className = "info-row";

        const name = document.createElement("span");
        name.textContent = category;

        const value = document.createElement("strong");
        value.textContent = `${count} detection(s)`;

        row.append(name, value);
        container.appendChild(row);
    });
}

function displayDetections(detections) {
    const tableBody = document.getElementById("detection-table-body");

    if (!tableBody) return;

    tableBody.innerHTML = "";

    if (!detections || detections.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="5">No categorized detections found.</td>
            </tr>
        `;
        return;
    }

    detections.forEach(detection => {
        const row = document.createElement("tr");

        const values = [
            detection.website_url,
            detection.categories.join(", "),
            detection.risk_level,
            detection.risk_score,
            detection.scanned_at
                ? new Date(detection.scanned_at).toLocaleString()
                : "N/A"
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");
            cell.textContent = value ?? "N/A";

            if (index === 2) {
                cell.className =
                    detection.risk_level === "High"
                        ? "risk-high"
                        : detection.risk_level === "Medium"
                            ? "risk-medium"
                            : "risk-low";
            }

            row.appendChild(cell);
        });

        tableBody.appendChild(row);
    });
}

function setText(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value ?? 0;
    }
}

function showError(message) {
    const container = document.getElementById("detection-table-body");

    if (container) {
        container.innerHTML = "";

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = message;

        row.appendChild(cell);
        container.appendChild(row);
    }
}
