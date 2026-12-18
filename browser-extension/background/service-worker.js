
console.log("RAVEN: Background service worker started.");

const DEFAULT_SETTINGS = {
    protectionEnabled: true
};

const DUPLICATE_WINDOW_MS = 30000;
const MAX_HISTORY = 100;

// Serialize scan processing to prevent simultaneous requests
// from bypassing duplicate detection.
let scanSaveQueue = Promise.resolve();

// Handle popup and content-script messages.
chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {

        // Return extension protection status.
        if (message.action === "GET_EXTENSION_STATUS") {
            chrome.storage.local.get(DEFAULT_SETTINGS)
                .then(settings => {
                    sendResponse({
                        success: true,
                        protectionEnabled: settings.protectionEnabled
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
                        duplicate: result.duplicate,
                        message: result.duplicate
                            ? "Duplicate scan ignored."
                            : "Scan result saved successfully."
                    });
                })
                .catch(error => {
                    console.error("RAVEN storage error:", error);

                    sendResponse({
                        success: false,
                        message: error.message
                    });
                });

            return true;
        }
    }
);


async function saveScanResult(scan, sender) {

    // Validate scan data.
    const validScore =
        Number.isInteger(scan.risk_score) &&
        scan.risk_score >= 0 &&
        scan.risk_score <= 100;

    const validRiskLevel =
        ["Low", "Medium", "High"].includes(scan.risk_level);

    if (
        !validScore ||
        !validRiskLevel ||
        typeof scan.website_url !== "string" ||
        typeof scan.hostname !== "string" ||
        !Array.isArray(scan.findings) ||
        !scan.findings.every(item => typeof item === "string") ||
        typeof scan.scanned_at !== "string" ||
        !Number.isFinite(Date.parse(scan.scanned_at))
    ) {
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

    // Find the latest scan for this website and browser tab.
    const latestScan = history.find(item =>
        item.website_url === scan.website_url &&
        item.tab_id === currentTabId
    );

    // Check whether this is an identical recent scan.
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
                duplicate: true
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

    // Save locally first.
    await chrome.storage.local.set({
        latestScan: record,
        scanHistory: limitedHistory,
        detectedThreats
    });

    console.log("RAVEN: Scan saved locally.");

    // Retrieve the dashboard authentication token.
    const authData = await chrome.storage.local.get([
        "ravenAuthToken"
    ]);

    const token = authData.ravenAuthToken;

    if (!token) {
        console.warn(
            "RAVEN: Scan saved locally; sign in to dashboard to sync."
        );

        return {
            saved: true,
            duplicate: false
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

    // Synchronize with FastAPI.
    try {
        const response = await fetch(
            "http://127.0.0.1:8000/api/scanner/browser-result",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${token}`
                },
                body: JSON.stringify(payload)
            }
        );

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
            "RAVEN: Browser scan synced to backend. Scan ID:",
            result.scan_id
        );

    } catch (error) {

        console.error(
            "RAVEN: Backend unavailable; scan remains saved locally.",
            error.message
        );
    }

    return {
        saved: true,
        duplicate: false
    };
}


// Receive authentication token from the RAVEN dashboard.
chrome.runtime.onMessageExternal.addListener(
    (message, sender, sendResponse) => {

        if (message.type !== "RAVEN_SAVE_TOKEN") {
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

        const allowedOrigins = [
            "http://127.0.0.1:5500",
            "http://localhost:5500"
        ];

        if (!allowedOrigins.includes(senderOrigin)) {
            sendResponse({
                success: false,
                message: "Unauthorized dashboard origin."
            });
            return;
        }

        // Validate authentication token.
        if (
            typeof message.token !== "string" ||
            message.token.length < 20
        ) {
            sendResponse({
                success: false,
                message: "Invalid authentication token."
            });
            return;
        }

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
