
document.addEventListener("DOMContentLoaded", () => {

    const API_URL = "http://127.0.0.1:8000";

    // Backend status elements
    const statusText = document.getElementById("backend-status");
    const statusIndicator = document.getElementById("backend-indicator");

    // Check FastAPI connection
    async function checkBackend() {

        try {

            const response = await fetch(`${API_URL}/api/health`);

            if (!response.ok) {
                throw new Error("Backend connection failed");
            }

            const data = await response.json();

            statusText.textContent = "Backend Online";
            statusText.style.color = "#22c55e";

            statusIndicator.style.background = "#22c55e";

            console.log("RAVEN Backend Connected:", data);

        } catch (error) {

            statusText.textContent = "Backend Offline";
            statusText.style.color = "#ef4444";

            statusIndicator.style.background = "#ef4444";

            console.error("RAVEN Backend Error:", error);

        }
    }

    // Initial connection check
    checkBackend();

    // Check again every 10 seconds
    setInterval(checkBackend, 10000);

});
