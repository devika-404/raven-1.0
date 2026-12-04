
chrome.runtime.onInstalled.addListener(() => {
    console.log("RAVEN extension installed successfully.");

    chrome.storage.local.set({
        protectionEnabled: false
    });
});

chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {

        if (message.action === "GET_EXTENSION_STATUS") {
            chrome.storage.local.get(
                ["protectionEnabled"],
                (result) => {
                    sendResponse({
                        success: true,
                        protectionEnabled:
                            result.protectionEnabled ?? false
                    });
                }
            );

            return true;
        }
    }
);
