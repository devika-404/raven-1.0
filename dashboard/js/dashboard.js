
document.addEventListener("DOMContentLoaded", () => {

    console.log("RAVEN Dashboard loaded successfully.");

    // Initial dashboard values.
    // These will be replaced with API data during integration.

    const dashboardData = {
        threats: 0,
        blockedWebsites: 0,
        incidents: 0,
        protectionEnabled: false
    };

    document.getElementById("threat-count").textContent =
        dashboardData.threats;

    document.getElementById("blocked-count").textContent =
        dashboardData.blockedWebsites;

    document.getElementById("incident-count").textContent =
        dashboardData.incidents;

    document.getElementById("protection-value").textContent =
        dashboardData.protectionEnabled ? "ON" : "OFF";

    console.log("Dashboard initialised:", dashboardData);

});
