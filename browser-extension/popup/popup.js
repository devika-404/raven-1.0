
"use strict";

console.log("RAVEN POPUP: JavaScript loaded.");

document.addEventListener("DOMContentLoaded", async () => {

    const statusElement = document.getElementById("status");
    const statusDot = document.getElementById("status-dot");
    const descriptionElement =
        document.getElementById("status-description");

    const toggleButton =
        document.getElementById("protection-toggle");

    const checkButton =
        document.getElementById("check-button");

    const titleElement =
        document.getElementById("page-title");

    const domainElement =
        document.getElementById("page-domain");

    const messageElement =
        document.getElementById("message");

    const riskScoreElement =
        document.getElementById("risk-score");

    const riskLevelElement =
        document.getElementById("risk-level");

    const riskBarFill =
        document.getElementById("risk-bar-fill");

    const riskFindingsElement =
        document.getElementById("risk-findings");

    const scanTimeElement =
        document.getElementById("scan-time");

    let protectionEnabled = false;
    let checkingPage = false;

    // Update protection status UI.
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

        updateProtectionUI(
            settings.protectionEnabled !== false
        );
    }

    // Clear previous inspection results.
    function clearResults() {

        titleElement.textContent = "Not checked yet";
        domainElement.textContent = "-";

        riskScoreElement.textContent = "--";
        riskLevelElement.textContent = "Not Scanned";
        riskLevelElement.className = "";

        riskBarFill.style.width = "0%";
        riskBarFill.style.background = "";

        riskFindingsElement.replaceChildren();

        const item = document.createElement("li");
        item.textContent = "No scan results available.";

        riskFindingsElement.appendChild(item);

        scanTimeElement.textContent = "Last scanned: Never";
    }

    // Validate response from content script.
    function isValidScanResponse(response) {

        return (
            response &&
            response.success === true &&
            typeof response.pageTitle === "string" &&
            typeof response.pageDomain === "string" &&
            Number.isInteger(response.riskScore) &&
            response.riskScore >= 0 &&
            response.riskScore <= 100 &&
            ["Low", "Medium", "High"].includes(
                response.riskLevel
            ) &&
            Array.isArray(response.findings) &&
            response.findings.every(
                finding => typeof finding === "string"
            ) &&
            typeof response.scannedAt === "string" &&
            Number.isFinite(Date.parse(response.scannedAt))
        );
    }

    // Display scan results.
    function displayResults(response) {

        titleElement.textContent = response.pageTitle;
        domainElement.textContent = response.pageDomain;

        riskScoreElement.textContent = response.riskScore;

        riskLevelElement.textContent =
            response.riskLevel + " Risk";

        riskLevelElement.className =
            response.riskLevel.toLowerCase();

        riskBarFill.style.width =
            response.riskScore + "%";

        riskBarFill.style.background =
            response.riskLevel === "High"
                ? "#ff6b6b"
                : response.riskLevel === "Medium"
                    ? "#f5b84b"
                    : "#3de3a0";

        riskFindingsElement.replaceChildren();

        if (response.findings.length === 0) {

            const item = document.createElement("li");

            item.textContent =
                "No suspicious characteristics detected.";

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
    }

    // Load settings when popup opens.
    try {

        await loadProtectionStatus();

    } catch (error) {

        console.error(
            "RAVEN: Unable to load protection settings.",
            error
        );

        messageElement.textContent =
            "Unable to load protection settings.";
    }

    // Update UI if protection setting changes elsewhere.
    chrome.storage.onChanged.addListener(
        (changes, areaName) => {

            if (
                areaName === "local" &&
                changes.protectionEnabled
            ) {
                updateProtectionUI(
                    changes.protectionEnabled.newValue !== false
                );
            }
        }
    );

    // Enable or disable protection.
    toggleButton.addEventListener("click", async () => {

        toggleButton.disabled = true;

        const newStatus = !protectionEnabled;

        try {

            await chrome.storage.local.set({
                protectionEnabled: newStatus
            });

            updateProtectionUI(newStatus);

            messageElement.textContent = newStatus
                ? "Protection enabled successfully."
                : "Protection disabled successfully.";

        } catch (error) {

            console.error(
                "RAVEN: Protection setting error.",
                error
            );

            messageElement.textContent =
                "Unable to update protection settings.";

        } finally {

            toggleButton.disabled = false;
        }
    });

    // Inspect the current webpage.
    checkButton.addEventListener("click", async () => {

        if (checkingPage) return;

        checkingPage = true;
        checkButton.disabled = true;

        messageElement.textContent =
            "Checking webpage...";

        clearResults();

        try {

            // Confirm protection is enabled.
            const settings = await chrome.storage.local.get({
                protectionEnabled: true
            });

            if (settings.protectionEnabled === false) {

                updateProtectionUI(false);

                throw new Error(
                    "RAVEN protection is disabled. Enable it first."
                );
            }

            updateProtectionUI(true);

            // Get active browser tab.
            const [tab] = await chrome.tabs.query({
                active: true,
                currentWindow: true
            });

            if (!tab || !tab.id) {
                throw new Error("No active tab found.");
            }

            console.log(
                "RAVEN POPUP: Target tab:",
                tab.url
            );

            // Restricted browser pages cannot be inspected
            // by ordinary content scripts.
            if (
                !tab.url ||
                !/^https?:\/\//i.test(tab.url)
            ) {
                throw new Error(
                    "This page cannot be inspected. Open a normal HTTP or HTTPS website."
                );
            }

            // Request inspection from content script.
            const response = await chrome.tabs.sendMessage(
                tab.id,
                {
                    action: "CHECK_CURRENT_PAGE"
                }
            );

            console.log(
                "RAVEN POPUP: Received response:",
                response
            );

            if (!response || response.success !== true) {

                throw new Error(
                    response?.message ||
                    "Could not inspect this webpage."
                );
            }

            if (!isValidScanResponse(response)) {
                throw new Error(
                    "The scan returned invalid data."
                );
            }

            // Display results.
            displayResults(response);

            messageElement.textContent =
                "Page checked. Risk: " +
                response.riskLevel +
                " (" +
                response.riskScore +
                "/100).";

        } catch (error) {

            clearResults();

            messageElement.textContent =
                "Inspection failed: " + error.message;

            console.error(
                "RAVEN POPUP: Inspection error:",
                error
            );

        } finally {

            checkingPage = false;
            checkButton.disabled = false;
        }
    });

});
