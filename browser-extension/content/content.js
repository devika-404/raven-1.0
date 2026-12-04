
console.log("RAVEN content script loaded.");

chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {

        if (message.action === "CHECK_CURRENT_PAGE") {
            sendResponse({
                success: true,
                pageTitle: document.title,
                pageUrl: window.location.href,
                pageDomain: window.location.hostname
            });
        }
    }
);
