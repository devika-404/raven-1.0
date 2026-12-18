
const AUTH_GUARD_API_BASE_URL = "http://127.0.0.1:8000";
(async function protectPage() {
    const token = sessionStorage.getItem("raven_token");

    function redirectToLogin() {
        sessionStorage.removeItem("raven_token");

        const isNestedPage = window.location.pathname.includes("/pages/");
        const loginPath = isNestedPage ? "../login.html" : "login.html";

        window.location.replace(loginPath);
    }

    if (!token) {
        redirectToLogin();
        return;
    }

    try {
const response = await fetch(`${AUTH_GUARD_API_BASE_URL}/api/auth/me`, {            method: "GET",
            headers: {
                "Authorization": `Bearer ${token}`
            }
        });

        if (!response.ok) {
            redirectToLogin();
            return;
        }

        const user = await response.json();

        // Make the authenticated user's details available to dashboard scripts.
        window.ravenCurrentUser = user;

    } catch (error) {
        console.error("Authentication check failed:", error);
        redirectToLogin();
    }
})();
