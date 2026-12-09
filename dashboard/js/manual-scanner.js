

const SCANNER_API = "http://127.0.0.1:8000/api/scanner/scan";

document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("manualScanForm");

    if (!form) return;

    form.addEventListener("submit", scanWebsite);
});

async function scanWebsite(event) {
    event.preventDefault();

    const urlInput = document.getElementById("websiteUrl");
    const scanButton = document.getElementById("scanButton");
    const results = document.getElementById("scanResults");
    const message = document.getElementById("scanMessage");

    const websiteUrl = urlInput.value.trim();
    const token = sessionStorage.getItem("raven_token");

    if (!token) {
        window.location.href = "../login.html";
        return;
    }

    if (!websiteUrl) {
        message.textContent = "Please enter a website URL.";
        return;
    }

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    message.textContent = "Analysing website URL...";
    results.hidden = true;

    try {
        const response = await fetch(SCANNER_API, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
            },
            body: JSON.stringify({
                website_url: websiteUrl
            })
        });

        const data = await response.json();

        if (response.status === 401) {
            sessionStorage.removeItem("raven_token");
            window.location.href = "../login.html";
            return;
        }

        if (!response.ok) {
            throw new Error(
                typeof data.detail === "string"
                    ? data.detail
                    : "Unable to scan this website."
            );
        }

        displayScanResults(data);

        message.textContent =
            "Website analysis completed successfully.";

    } catch (error) {
        message.textContent = error.message;
        results.hidden = true;

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Scan Website";
    }
}


function displayScanResults(data) {

    const results = document.getElementById("scanResults");

    document.getElementById("resultUrl").textContent =
        data.website_url || "N/A";

    document.getElementById("resultRisk").textContent =
        data.risk_level || "Unknown";

    document.getElementById("resultScore").textContent =
        `${data.risk_score ?? 0}/100`;

    document.getElementById("resultScanId").textContent =
        data.scan_id ?? "N/A";

    const scannedAt = data.scanned_at
        ? new Date(data.scanned_at).toLocaleString()
        : "Not available";

    document.getElementById("resultScannedAt").textContent =
        scannedAt;

    // Display detection findings
    const findingsList = document.getElementById("resultFindings");
    findingsList.replaceChildren();

    if (data.findings && data.findings.length > 0) {

        data.findings.forEach(finding => {

            const item = document.createElement("li");

            if (typeof finding === "string") {
                item.textContent = finding;
            } else {
                const points = finding.points ?? 0;

                item.textContent =
                    `${finding.check}: ${finding.description} (+${points} points)`;
            }

            findingsList.appendChild(item);
        });

    } else {
        const item = document.createElement("li");
        item.textContent = "No suspicious URL patterns detected.";
        findingsList.appendChild(item);
    }

    // Display passed security checks
    const checksList = document.getElementById("resultChecks");
    checksList.replaceChildren();

    if (data.checks_passed && data.checks_passed.length > 0) {

        data.checks_passed.forEach(check => {
            const item = document.createElement("li");
            item.textContent = check;
            checksList.appendChild(item);
        });

    } else {
        const item = document.createElement("li");
        item.textContent = "No additional checks reported.";
        checksList.appendChild(item);
    }

    // Display recommendation
    document.getElementById("resultRecommendation").textContent =
        data.recommendation || "No recommendation available.";

    results.hidden = false;
}

async function loadScanHistory() {

    const token = sessionStorage.getItem("raven_token");
    const historyBody = document.getElementById("scanHistoryBody");
    const message = document.getElementById("historyMessage");

    if (!token) {
        window.location.href = "../login.html";
        return;
    }

    message.textContent = "Loading scan history...";
    historyBody.replaceChildren();

    try {

        const response = await fetch(
            "http://127.0.0.1:8000/api/scanner/history",
            {
                headers: {
                    "Authorization": `Bearer ${token}`
                }
            }
        );

        const data = await response.json();

        if (response.status === 401) {
            sessionStorage.removeItem("raven_token");
            window.location.href = "../login.html";
            return;
        }

        if (!response.ok) {
            throw new Error("Unable to load scan history.");
        }

        if (!data.history || data.history.length === 0) {
            message.textContent = "No previous scans found.";
            return;
        }

        message.textContent =
            `Showing ${data.total_scans} recent scans.`;

        data.history.forEach(scan => {

            const row = document.createElement("tr");

            const values = [
                scan.website_url,
                scan.risk_level,
                `${scan.risk_score}/100`,
                scan.status,
                scan.scanned_at
                    ? new Date(scan.scanned_at).toLocaleString()
                    : "N/A"
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value;
                row.appendChild(cell);
            });

            historyBody.appendChild(row);
        });

    } catch (error) {
        message.textContent = error.message;
    }
}

document.addEventListener("DOMContentLoaded", () => {

    loadScanHistory();

    const refreshButton = document.getElementById("refreshHistory");

    if (refreshButton) {
        refreshButton.addEventListener("click", loadScanHistory);
    }

});
