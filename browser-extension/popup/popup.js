console.log("RAVEN POPUP: JavaScript loaded.");
document.addEventListener("DOMContentLoaded", async () => {

    const statusElement = document.getElementById("status");
    const statusDot = document.getElementById("status-dot");
    const descriptionElement =
        document.getElementById("status-description");

    const toggleButton =
        document.getElementById("protection-toggle");

    const checkButton = document.getElementById("check-button");
    const titleElement = document.getElementById("page-title");
    const domainElement = document.getElementById("page-domain");
    const messageElement = document.getElementById("message");

    const riskScoreElement = document.getElementById("risk-score");
const riskLevelElement = document.getElementById("risk-level");
const riskBarFill = document.getElementById("risk-bar-fill");
const riskFindingsElement = document.getElementById("risk-findings");
const scanTimeElement = document.getElementById("scan-time");

    let protectionEnabled = false;

    function updateProtectionUI(enabled) {
        protectionEnabled = enabled;

        statusElement.textContent = enabled
            ? "Protection Enabled"
            : "Protection Disabled";

        descriptionElement.textContent = enabled
            ? "Browser monitoring is enabled"
            : "Browser monitoring is disabled";

        statusDot.classList.toggle("on", enabled);

        toggleButton.textContent = enabled
            ? "Disable Protection"
            : "Enable Protection";
    }

    // Load saved protection status.
    async function loadProtectionStatus() {
        const settings = await chrome.storage.local.get({
            protectionEnabled: true
        });

        updateProtectionUI(settings.protectionEnabled);
    }

    await loadProtectionStatus();

    // Enable or disable protection.
    toggleButton.addEventListener("click", async () => {
        const newStatus = !protectionEnabled;

        await chrome.storage.local.set({
            protectionEnabled: newStatus
        });

        updateProtectionUI(newStatus);

        messageElement.textContent = newStatus
            ? "Protection enabled successfully."
            : "Protection disabled successfully.";
    });

    // Inspect the current webpage.
    checkButton.addEventListener("click", async () => {
        console.log("RAVEN POPUP: Check button clicked.");

        messageElement.textContent = "Checking webpage...";

        try {
            const [tab] = await chrome.tabs.query({
                active: true,
                currentWindow: true
            });

            if (!tab || !tab.id) {
                throw new Error("No active tab found.");
            }

           console.log("RAVEN POPUP: Target tab ID:", tab.id);
console.log("RAVEN POPUP: Target tab URL:", tab.url);

const response = await chrome.tabs.sendMessage(
    tab.id,
    { action: "CHECK_CURRENT_PAGE" }
);

console.log("RAVEN POPUP: Received response:", response);
console.log("RAVEN POPUP: Tab ID:", tab.id);
console.log("RAVEN POPUP: Response:", response);
          if (!response || !response.success) {
    console.error("RAVEN POPUP: Invalid response:", response);
    throw new Error(
        response?.message || "Could not inspect this page."
    );
}

            titleElement.textContent = response.pageTitle;
            domainElement.textContent = response.pageDomain;
            riskScoreElement.textContent = response.riskScore;

riskLevelElement.textContent =
    response.riskLevel + " Risk";

riskLevelElement.className =
    response.riskLevel.toLowerCase();

riskBarFill.style.width = response.riskScore + "%";

riskBarFill.style.background =
    response.riskLevel === "High"
        ? "#ff6b6b"
        : response.riskLevel === "Medium"
            ? "#f5b84b"
            : "#3de3a0";

riskFindingsElement.replaceChildren();

if (response.findings.length === 0) {
    const item = document.createElement("li");
    item.textContent = "No suspicious characteristics detected.";
    riskFindingsElement.appendChild(item);
} else {
    response.findings.forEach(finding => {
        const item = document.createElement("li");
        item.textContent = finding;
        riskFindingsElement.appendChild(item);
    });
}

scanTimeElement.textContent =
    "Last scanned: " +
    new Date(response.scannedAt).toLocaleString();
            messageElement.textContent =
                "Page checked. Risk: " +
                response.riskLevel +
                " (" + response.riskScore + "/100).";

        } catch (error) {
messageElement.textContent =
    "Inspection failed: " + error.message;

            console.error("RAVEN error:", error);
        }
    });
});