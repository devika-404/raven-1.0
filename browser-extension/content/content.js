
(function () {
    "use strict";

    console.log("RAVEN: Protection-aware content script loaded.");

    let protectionEnabled = true;
    let mutationTimer = null;

    const OBSERVER_DEBOUNCE_MS = 1000;
    const MAX_PAGE_TEXT_LENGTH = 10000;

    async function getProtectionStatus() {
        const settings = await chrome.storage.local.get({
            protectionEnabled: true
        });

        protectionEnabled = settings.protectionEnabled !== false;

        return protectionEnabled;
    }

    function analyzePage() {
        const pageURL = location.href;
        const hostname = location.hostname;

        const findings = [];
        let riskScore = 0;

        function addFinding(description, points) {
            findings.push(description);
            riskScore += points;
        }

        // Check for password fields on unencrypted pages.
        const passwordFields = document.querySelectorAll(
            'input[type="password"]'
        );

        if (passwordFields.length > 0 && location.protocol === "http:") {
            addFinding(
                "Password input detected on an unencrypted HTTP page.",
                35
            );
        }

        // Check for forms submitting data to another hostname.
        document.querySelectorAll("form").forEach(form => {
            const action = form.getAttribute("action");

            if (!action || !action.trim()) return;

            try {
                const actionURL = new URL(action, location.href);

                if (
                    actionURL.hostname !== hostname &&
                    ["http:", "https:"].includes(actionURL.protocol)
                ) {
                    addFinding(
                        "A form submits data to a different domain.",
                        20
                    );
                }
            } catch (error) {
                // Ignore malformed form actions.
            }
        });

        // Check for multiple password fields.
        if (passwordFields.length >= 3) {
            addFinding(
                "Multiple password fields detected on the same page.",
                15
            );
        }

        // Check suspicious URL patterns.
        const suspiciousTerms = [
            "verify-account",
            "secure-login",
            "account-update",
            "confirm-password",
            "signin-verify"
        ];

        if (
            suspiciousTerms.some(term =>
                pageURL.toLowerCase().includes(term)
            )
        ) {
            addFinding(
                "URL contains a suspicious account-verification pattern.",
                15
            );
        }

        // Limit the amount of page text processed.
        const pageText = document.body
            ? document.body.innerText
                .slice(0, MAX_PAGE_TEXT_LENGTH)
                .toLowerCase()
            : "";

        const urgencyTerms = [
            "account suspended",
            "verify immediately",
            "account will be blocked",
            "urgent password update",
            "immediate action required"
        ];

        if (
            urgencyTerms.some(term => pageText.includes(term))
        ) {
            addFinding(
                "Page contains urgent account-related language.",
                10
            );
        }

        riskScore = Math.min(riskScore, 100);

        const riskLevel = riskScore >= 60
            ? "High"
            : riskScore >= 30
                ? "Medium"
                : "Low";

        return {
            type: "RAVEN_SCAN_RESULT",
            website_url: pageURL,
            hostname,
            page_title: document.title,
            risk_score: riskScore,
            risk_level: riskLevel,
            findings,
            scanned_at: new Date().toISOString()
        };
    }

    function saveResult(result) {
        try {
            chrome.runtime.sendMessage(result, response => {
                if (chrome.runtime.lastError) {
                    console.warn(
                        "RAVEN background connection:",
                        chrome.runtime.lastError.message
                    );
                    return;
                }

                if (!response || !response.success) {
                    console.warn(
                        "RAVEN: Scan result could not be saved.",
                        response?.message
                    );
                    return;
                }

                console.log(
                    "RAVEN background response:",
                    response
                );
            });
        } catch (error) {
            console.error(
                "RAVEN: Unable to send scan result.",
                error
            );
        }
    }

    function performScan() {
        const result = analyzePage();

        console.log("RAVEN: Page analysis:", result);

        saveResult(result);

        return result;
    }

    async function scanIfEnabled() {
        try {
            const enabled = await getProtectionStatus();

            if (!enabled) {
                console.log(
                    "RAVEN: Protection disabled. Scan skipped."
                );
                return null;
            }

            return performScan();

        } catch (error) {
            console.error(
                "RAVEN: Unable to check protection status.",
                error
            );

            return null;
        }
    }

    // Handle manual scans requested by the popup.
    chrome.runtime.onMessage.addListener(
        (message, sender, sendResponse) => {

            if (message.action !== "CHECK_CURRENT_PAGE") {
                return;
            }

            getProtectionStatus()
                .then(enabled => {

                    if (!enabled) {
                        sendResponse({
                            success: false,
                            message: "RAVEN protection is disabled."
                        });
                        return;
                    }

                    const result = performScan();

                    sendResponse({
                        success: true,
                        pageTitle: result.page_title,
                        pageDomain: result.hostname,
                        riskScore: result.risk_score,
                        riskLevel: result.risk_level,
                        findings: result.findings,
                        scannedAt: result.scanned_at
                    });
                })
                .catch(error => {
                    console.error("RAVEN:", error);

                    sendResponse({
                        success: false,
                        message: "Unable to read protection settings."
                    });
                });

            return true;
        }
    );

    // React to changes made through the popup.
    chrome.storage.onChanged.addListener(
        (changes, areaName) => {

            if (
                areaName !== "local" ||
                !changes.protectionEnabled
            ) {
                return;
            }

            protectionEnabled =
                changes.protectionEnabled.newValue !== false;

            if (protectionEnabled) {
                console.log("RAVEN: Protection enabled.");
                scanIfEnabled();
            } else {
                console.log("RAVEN: Protection disabled.");

                clearTimeout(mutationTimer);
            }
        }
    );

    // Monitor dynamic webpage changes.
    const pageObserver = new MutationObserver(() => {

        if (!protectionEnabled) {
            return;
        }

        clearTimeout(mutationTimer);

        mutationTimer = setTimeout(() => {
            scanIfEnabled();
        }, OBSERVER_DEBOUNCE_MS);
    });

    if (document.documentElement) {
        pageObserver.observe(document.documentElement, {
            childList: true,
            subtree: true,
            characterData: true,
            attributes: true,
            attributeFilter: ["type", "action"]
        });

        console.log(
            "RAVEN: Dynamic page monitoring started."
        );
    }

    // Initial page analysis.
    scanIfEnabled();

})();
