document.addEventListener("DOMContentLoaded", async () => {

    const statusElement = document.getElementById("status");
    const statusDot = document.getElementById("status-dot"); // new
    const descriptionElement =
        document.getElementById("status-description");

    const checkButton = document.getElementById("check-button");
    const titleElement = document.getElementById("page-title");
    const domainElement = document.getElementById("page-domain");
    const messageElement = document.getElementById("message");

    // Get current protection status
    chrome.runtime.sendMessage(
        { action: "GET_EXTENSION_STATUS" },
        (response) => {

            if (chrome.runtime.lastError || !response) {
                statusElement.textContent = "Status unavailable";
                return;
            }

            const enabled = response.protectionEnabled;

            statusElement.textContent = enabled
                ? "Protection Enabled"
                : "Protection Disabled";

            descriptionElement.textContent = enabled
                ? "Protection setting is enabled"
                : "Initial development mode";

            statusDot.classList.toggle("on", enabled); // new
        }
    );

    // Check the currently active webpage
    checkButton.addEventListener("click", async () => {

        messageElement.textContent = "Checking webpage...";
        console.log("RAVEN: Check button clicked");
        try {
            const [tab] = await chrome.tabs.query({
                active: true,
                currentWindow: true
            });

            if (!tab || !tab.id) {
                throw new Error("No active tab found.");
            }
            console.log("RAVEN: Sending message to tab", tab.id);
            const response = await chrome.tabs.sendMessage(
                tab.id,
                { action: "CHECK_CURRENT_PAGE" }
            );
            console.log("RAVEN: Received response", response);

            if (!response || !response.success) {
                throw new Error("Could not read webpage information.");
            }

            titleElement.textContent = response.pageTitle;
            domainElement.textContent = response.pageDomain;

            messageElement.textContent =
                "Webpage information retrieved successfully.";

        } catch (error) {

            messageElement.textContent =
                "Unable to inspect this page. Try a normal website.";

            console.error("RAVEN error:", error);
        }
    });
});