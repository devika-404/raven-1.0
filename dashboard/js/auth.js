
// ==========================================
// RAVEN - Authentication JavaScript
// Login, Registration and Extension Connection
// ==========================================

const API_BASE_URL = "http://127.0.0.1:8000";

// Your actual Chrome Extension ID
const EXTENSION_ID = "aiddehdkbhillmpiipldmikelojfojfb";


// ==========================================
// EXTENSION TOKEN CONNECTION
// ==========================================


function connectExtension(accessToken) {
    return new Promise(resolve => {
        if (!EXTENSION_ID) {
            console.warn("RAVEN Extension ID is not configured.");
            resolve(false);
            return;
        }

        if (!window.chrome?.runtime?.sendMessage) {
            console.warn("Chrome extension messaging is unavailable.");
            resolve(false);
            return;
        }

        chrome.runtime.sendMessage(
            EXTENSION_ID,
            {
                type: "RAVEN_SAVE_TOKEN",
                token: accessToken
            },
            response => {
                if (chrome.runtime.lastError) {
                    console.warn(
                        "RAVEN extension connection:",
                        chrome.runtime.lastError.message
                    );
                    resolve(false);
                    return;
                }

                if (response?.success) {
                    console.log(
                        "RAVEN extension authentication successful."
                    );
                    resolve(true);
                } else {
                    console.warn(
                        "RAVEN extension authentication failed:",
                        response?.message
                    );
                    resolve(false);
                }
            }
        );
    });
}


// ==========================================
// LOGIN
// ==========================================

const loginForm = document.getElementById("loginForm");

if (loginForm) {

    loginForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const email = document.getElementById("email").value.trim();
        const password = document.getElementById("password").value;

        const message = document.getElementById("authMessage");
        const button = document.getElementById("loginButton");

        button.disabled = true;
        button.textContent = "Signing in...";
        message.textContent = "";

        try {

            const response = await fetch(
                `${API_BASE_URL}/api/auth/login`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        email: email,
                        password: password
                    })
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.detail || "Login failed. Please try again."
                );
            }

            if (!data.access_token) {
                throw new Error(
                    "The server did not return an access token."
                );
            }

            // Save token in dashboard session.
            sessionStorage.setItem(
                "raven_token",
                data.access_token
            );

            message.style.color = "#19f0c8";
            message.textContent =
                "Login successful! Redirecting...";

           // Connect browser extension before redirecting.
await connectExtension(data.access_token);

// Open dashboard.
window.location.href = "index.html";
        } catch (error) {

            message.style.color = "#ff7777";
            message.textContent = error.message;

        } finally {

            button.disabled = false;
            button.textContent = "Sign In";

        }

    });

}


// ==========================================
// REGISTRATION
// ==========================================

const registerForm = document.getElementById("registerForm");

if (registerForm) {

    registerForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const full_name =
            document.getElementById("full_name").value.trim();

        const email =
            document.getElementById("email").value.trim();

        const password =
            document.getElementById("password").value;

        const confirmPassword =
            document.getElementById("confirmPassword").value;

        const message =
            document.getElementById("authMessage");

        const button =
            document.getElementById("registerButton");

        // Check password confirmation.
        if (password !== confirmPassword) {

            message.style.color = "#ff7777";
            message.textContent = "Passwords do not match.";

            return;
        }

        button.disabled = true;
        button.textContent = "Creating account...";
        message.textContent = "";

        try {

            const response = await fetch(
                `${API_BASE_URL}/api/auth/register`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        full_name: full_name,
                        email: email,
                        password: password
                    })
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.detail || "Registration failed."
                );
            }

            message.style.color = "#19f0c8";

            message.textContent =
                "Account created successfully! Redirecting to login...";

            registerForm.reset();

            setTimeout(() => {
                window.location.href = "login.html";
            }, 1500);

        } catch (error) {

            message.style.color = "#ff7777";
            message.textContent = error.message;

        } finally {

            button.disabled = false;
            button.textContent = "Create Account";

        }

    });

}
