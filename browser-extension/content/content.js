
// RAVEN - Live Website Detection
// This script checks page structure and suspicious characteristics.
// It never reads or stores user-entered passwords.

(function () {
    "use strict";
    console.log("RAVEN: Content script loaded successfully.");

    const findings = [];
    let riskScore = 0;

    function addFinding(description, points) {
        findings.push(description);
        riskScore += points;
    }

    function analyzePage() {
        const pageURL = window.location.href;
        const hostname = window.location.hostname;

        // 1. Check whether a password form is served over HTTP.
        const passwordFields = document.querySelectorAll(
            'input[type="password"]'
        );

        if (passwordFields.length > 0 && location.protocol === "http:") {
            addFinding(
                "Password input detected on an unencrypted HTTP page.",
                35
            );
        }

        // 2. Check whether forms submit data to another domain.
        const forms = document.querySelectorAll("form");

        forms.forEach(form => {
            const action = form.getAttribute("action");

            if (!action || action.trim() === "") return;

            try {
                const actionURL = new URL(action, window.location.href);

                if (
                    actionURL.hostname !== hostname &&
                    (actionURL.protocol === "http:" ||
                     actionURL.protocol === "https:")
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

        // 3. Check for multiple password fields.
        if (passwordFields.length >= 3) {
            addFinding(
                "Multiple password fields detected on the same page.",
                15
            );
        }

        // 4. Check suspicious URL terms.
        const suspiciousTerms = [
            "verify-account",
            "secure-login",
            "account-update",
            "confirm-password",
            "signin-verify"
        ];

        const lowerURL = pageURL.toLowerCase();

        if (suspiciousTerms.some(term => lowerURL.includes(term))) {
            addFinding(
                "URL contains a suspicious account-verification pattern.",
                15
            );
        }

        // 5. Check for urgency-related language in visible page text.
        const pageText = document.body.innerText.toLowerCase();

        const urgencyTerms = [
            "account suspended",
            "verify immediately",
            "account will be blocked",
            "urgent password update",
            "immediate action required"
        ];

        const matchedTerms = urgencyTerms.filter(term =>
            pageText.includes(term)
        );

        if (matchedTerms.length > 0) {
            addFinding(
                "Page contains urgent account-related language.",
                10
            );
        }

        riskScore = Math.min(riskScore, 100);

        let riskLevel = "Low";

        if (riskScore >= 60) {
            riskLevel = "High";
        } else if (riskScore >= 30) {
            riskLevel = "Medium";
        }

        const result = {
            type: "RAVEN_SCAN_RESULT",
            website_url: pageURL,
            hostname: hostname,
            risk_score: riskScore,
            risk_level: riskLevel,
            findings: findings,
            scanned_at: new Date().toISOString()
        };

        console.log("RAVEN Live Analysis:", result);

        // Send results to the background service worker.
        try {
            chrome.runtime.sendMessage(result, response => {
                if (chrome.runtime.lastError) {
                    console.warn(
                        "RAVEN background connection:",
                        chrome.runtime.lastError.message
                    );
                    return;
                }

                console.log("RAVEN response:", response);
            });
        } catch (error) {
            console.error("RAVEN message error:", error);
        }
    }
    console.log("RAVEN: Starting page analysis...");
    // Run analysis after the page loads.
    analyzePage();

    console.log("RAVEN: Page analysis function completed.");

})();