
console.log("RAVEN: Background service worker started.");

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

    if (message.type !== "RAVEN_SCAN_RESULT") {
        return;
    }

    saveScanResult(message)
        .then(() => {
            console.log("RAVEN: Scan successfully saved.");

            sendResponse({
                success: true,
                message: "Scan result saved successfully."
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
});

async function saveScanResult(scan) {

    const stored = await chrome.storage.local.get([
        "scanHistory"
    ]);

    const history = stored.scanHistory || [];

    const record = {
        website_url: scan.website_url,
        hostname: scan.hostname,
        risk_score: scan.risk_score,
        risk_level: scan.risk_level,
        findings: scan.findings,
        scanned_at: scan.scanned_at,
        tab_id: null
    };

    history.unshift(record);

    const detectedThreats = history.filter(item =>
        item.risk_level === "High" ||
        item.risk_level === "Medium"
    ).length;

    await chrome.storage.local.set({
        latestScan: record,
        scanHistory: history.slice(0, 100),
        detectedThreats: detectedThreats
    });
}
