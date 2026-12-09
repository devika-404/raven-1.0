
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
    message.textContent = "";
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
                    : "Unable to scan this website. Check the URL and try again."
            );
        }

        displayScanResults(data);
        message.textContent = "Scan completed successfully.";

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

    const findingsList = document.getElementById("resultFindings");
    findingsList.replaceChildren();

    if (data.findings && data.findings.length > 0) {
        data.findings.forEach(finding => {
            const item = document.createElement("li");
            item.textContent = finding;
            findingsList.appendChild(item);
        });
    } else {
        const item = document.createElement("li");
        item.textContent = "No suspicious URL patterns were detected.";
        findingsList.appendChild(item);
    }

    results.hidden = false;
}
