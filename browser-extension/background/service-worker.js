

"use strict";

console.log("RAVEN: Background service worker started.");

const DEFAULT_SETTINGS = {
    protectionEnabled: true
};

const DUPLICATE_WINDOW_MS = 30000;
const MAX_HISTORY = 100;
const BACKEND_TIMEOUT_MS = 10000;

const BACKEND_URL =
    "http://127.0.0.1:8000/api/scanner/browser-result";

const ALLOWED_DASHBOARD_ORIGINS = [
    "http://127.0.0.1:5500",
    "http://localhost:5500"
];

// Serialize scan processing to prevent simultaneous
// requests from bypassing duplicate detection.
let scanSaveQueue = Promise.resolve();


// Handle popup and content-script messages.
chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {

        if (!message || typeof message !== "object") {
            return;
        }

        // Return extension protection status.
        if (message.action === "GET_EXTENSION_STATUS") {

            chrome.storage.local.get(DEFAULT_SETTINGS)
                .then(settings => {
                    sendResponse({
                        success: true,
                        protectionEnabled:
                            settings.protectionEnabled !== false
                    });
                })
                .catch(error => {
                    sendResponse({
                        success: false,
                        message: error.message
                    });
                });

            return true;
        }

        // Save browser scan results.
        if (message.type === "RAVEN_SCAN_RESULT") {

            const operation = scanSaveQueue.then(
                () => saveScanResult(message, sender)
            );

            scanSaveQueue = operation.catch(() => {});

            operation
                .then(result => {
                    sendResponse({
                        success: true,
                        saved: result.saved,
                        duplicate: result.duplicate,
                        synced: result.synced,
                        message: result.duplicate
                            ? "Duplicate scan ignored."
                            : result.synced
                                ? "Scan saved and synced successfully."
                                : "Scan saved locally. Backend sync pending."
                    });
                })
                .catch(error => {
                    console.error(
                        "RAVEN: Scan processing error:",
                        error
                    );

                    sendResponse({
                        success: false,
                        message: error.message
                    });
                });

            return true;
        }
    }
);


// Validate incoming scan data.
function validateScan(scan) {

    if (!scan || typeof scan !== "object") {
        return false;
    }

    const validScore =
        Number.isInteger(scan.risk_score) &&
        scan.risk_score >= 0 &&
        scan.risk_score <= 100;

    const validRiskLevel =
        ["Low", "Medium", "High"].includes(scan.risk_level);

    const validURL = (() => {
        try {
            const parsedURL = new URL(scan.website_url);

            return (
                ["http:", "https:"].includes(parsedURL.protocol) &&
                parsedURL.hostname === scan.hostname
            );
        } catch (error) {
            return false;
        }
    })();

    const validFindings =
        Array.isArray(scan.findings) &&
        scan.findings.length <= 50 &&
        scan.findings.every(item =>
            typeof item === "string" &&
            item.length <= 500
        );

    const validTimestamp =
        typeof scan.scanned_at === "string" &&
        Number.isFinite(Date.parse(scan.scanned_at));

    const validTitle =
        scan.page_title === undefined ||
        (
            typeof scan.page_title === "string" &&
            scan.page_title.length <= 1000
        );

    return (
        validScore &&
        validRiskLevel &&
        validURL &&
        validFindings &&
        validTimestamp &&
        validTitle
    );
}


// Save and synchronize a scan result.
async function saveScanResult(scan, sender) {

    if (!validateScan(scan)) {
        throw new Error("Invalid scan result.");
    }

    // Read existing scan history.
    const stored = await chrome.storage.local.get([
        "scanHistory"
    ]);

    const history = Array.isArray(stored.scanHistory)
        ? stored.scanHistory
        : [];

    const currentTabId = sender.tab?.id ?? null;
    const currentTime = Date.parse(scan.scanned_at);

    // Find the latest scan for this website and tab.
    const latestScan = history.find(item =>
        item.website_url === scan.website_url &&
        item.tab_id === currentTabId
    );

    // Check for an identical recent scan.
    if (latestScan) {

        const latestTime = Date.parse(latestScan.scanned_at);

        const withinDuplicateWindow =
            Number.isFinite(latestTime) &&
            currentTime >= latestTime &&
            currentTime - latestTime < DUPLICATE_WINDOW_MS;

        const sameRisk =
            latestScan.risk_score === scan.risk_score &&
            latestScan.risk_level === scan.risk_level;

        const sameFindings =
            JSON.stringify(latestScan.findings) ===
            JSON.stringify(scan.findings);

        if (
            withinDuplicateWindow &&
            sameRisk &&
            sameFindings
        ) {
            console.log("RAVEN: Duplicate scan ignored.");

            return {
                saved: false,
                duplicate: true,
                synced: false
            };
        }
    }

    // Prepare the scan record.
    const record = {
        website_url: scan.website_url,
        hostname: scan.hostname,
        page_title: scan.page_title || "",
        risk_score: scan.risk_score,
        risk_level: scan.risk_level,
        findings: scan.findings,
        scanned_at: scan.scanned_at,
        tab_id: currentTabId
    };

    history.unshift(record);

    // Keep only the latest 100 records.
    const limitedHistory = history.slice(0, MAX_HISTORY);

    const detectedThreats = limitedHistory.filter(item =>
        item.risk_level === "High" ||
        item.risk_level === "Medium"
    ).length;

    // Save locally before attempting backend synchronization.
    await chrome.storage.local.set({
        latestScan: record,
        scanHistory: limitedHistory,
        detectedThreats
    });

    console.log("RAVEN: Scan saved locally.");

    // Retrieve dashboard authentication token.
    const authData = await chrome.storage.local.get([
        "ravenAuthToken"
    ]);

    const token = authData.ravenAuthToken;

    if (
        typeof token !== "string" ||
        token.length === 0
    ) {
        console.warn(
            "RAVEN: Scan saved locally. Sign in to synchronize."
        );

        return {
            saved: true,
            duplicate: false,
            synced: false
        };
    }

    // Prepare backend payload.
    const payload = {
        website_url: scan.website_url,
        hostname: scan.hostname,
        page_title: scan.page_title || "",
        risk_score: scan.risk_score,
        risk_level: scan.risk_level,
        findings: scan.findings,
        scanned_at: scan.scanned_at
    };

    // Synchronize with FastAPI with a timeout.
    const controller = new AbortController();

    const timeoutId = setTimeout(() => {
        controller.abort();
    }, BACKEND_TIMEOUT_MS);

    try {
        const response = await fetch(BACKEND_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
            },
            body: JSON.stringify(payload),
            signal: controller.signal
        });

        if (!response.ok) {

            console.error(
                "RAVEN: Backend sync failed. HTTP status:",
                response.status
            );

            if (response.status === 401) {
                console.warn(
                    "RAVEN: Authentication token may have expired. Sign in again."
                );
            }

            return {
                saved: true,
                duplicate: false,
                synced: false
            };
        }

        const result = await response.json();

        console.log(
            "RAVEN: Browser scan synced successfully. Scan ID:",
            result.scan_id
        );

        return {
            saved: true,
            duplicate: false,
            synced: true
        };

    } catch (error) {

        if (error.name === "AbortError") {
            console.error(
                "RAVEN: Backend request timed out."
            );
        } else {
            console.error(
                "RAVEN: Backend unavailable. Scan remains saved locally.",
                error.message
            );
        }

        return {
            saved: true,
            duplicate: false,
            synced: false
        };

    } finally {
        clearTimeout(timeoutId);
    }
}


// Receive authentication token from the RAVEN dashboard.
chrome.runtime.onMessageExternal.addListener(
    (message, sender, sendResponse) => {

        if (
            !message ||
            message.type !== "RAVEN_SAVE_TOKEN"
        ) {
            return;
        }

        // Validate dashboard origin.
        let senderOrigin;

        try {
            senderOrigin = new URL(sender.url).origin;
        } catch (error) {
            sendResponse({
                success: false,
                message: "Invalid dashboard origin."
            });
            return;
        }

        if (
            !ALLOWED_DASHBOARD_ORIGINS.includes(senderOrigin)
        ) {
            sendResponse({
                success: false,
                message: "Unauthorized dashboard origin."
            });
            return;
        }

        // Validate authentication token.
        if (
            typeof message.token !== "string" ||
            message.token.length < 20 ||
            message.token.length > 8192
        ) {
            sendResponse({
                success: false,
                message: "Invalid authentication token."
            });
            return;
        }

        // Store the dashboard token.
        chrome.storage.local.set({
            ravenAuthToken: message.token
        })
            .then(() => {
                sendResponse({
                    success: true,
                    message: "Dashboard authentication connected."
                });
            })
            .catch(error => {
                sendResponse({
                    success: false,
                    message: error.message
                });
            });

        return true;
    }
);
