const storageKey = "secure_storage_token";
const roleKey = "secure_storage_role";
const sessionUserKey = "secure_storage_user";

const activityConsole = document.getElementById("activityConsole");
const sessionLabel = document.getElementById("sessionLabel");
const roleLabel = document.getElementById("roleLabel");
const statusDot = document.getElementById("statusDot");

const metricUsers = document.getElementById("metricUsers");
const metricObjects = document.getElementById("metricObjects");
const metricLockouts = document.getElementById("metricLockouts");

const retrievedSecret = document.getElementById("retrievedSecret");
const metadataOutput = document.getElementById("metadataOutput");
const dashboardOutput = document.getElementById("dashboardOutput");

function getToken() {
    return window.localStorage.getItem(storageKey);
}

function getRole() {
    return window.localStorage.getItem(roleKey) || "guest";
}

function getSessionUser() {
    return window.localStorage.getItem(sessionUserKey) || "unknown";
}

function setSession(token, role, username) {
    window.localStorage.setItem(storageKey, token);
    window.localStorage.setItem(roleKey, role);
    window.localStorage.setItem(sessionUserKey, username);
    updateSessionView();
}

function clearSession() {
    window.localStorage.removeItem(storageKey);
    window.localStorage.removeItem(roleKey);
    window.localStorage.removeItem(sessionUserKey);
    updateSessionView();
}

function updateSessionView() {
    const token = getToken();
    const role = getRole();
    const username = getSessionUser();

    if (token) {
        statusDot.classList.add("active");
        sessionLabel.textContent = `${username} authenticated`;
        roleLabel.textContent = `Role: ${role}`;
    } else {
        statusDot.classList.remove("active");
        sessionLabel.textContent = "Not authenticated";
        roleLabel.textContent = "Role: guest";
    }
}

function appendConsole(message, tone = "info") {
    const entry = document.createElement("div");
    entry.className = `console-entry ${tone}`;
    entry.innerHTML = `<strong>${new Date().toLocaleTimeString()}</strong> ${message}`;
    activityConsole.prepend(entry);
}

async function requestJson(url, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Content-Type", "application/json");

    const token = getToken();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }

    const response = await fetch(url, { ...options, headers });
    const text = await response.text();
    const payload = text ? JSON.parse(text) : {};

    if (!response.ok) {
        throw new Error(payload.detail || "Request failed.");
    }

    return payload;
}

async function handleRegister(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const username = form.get("username");
    const password = form.get("password");

    try {
        const payload = await requestJson("/auth/register", {
            method: "POST",
            body: JSON.stringify({ username, password }),
        });
        appendConsole(`Registered <strong>${username}</strong>. ${payload.message}`);
        event.currentTarget.reset();
    } catch (error) {
        appendConsole(`Registration failed: ${error.message}`, "error");
    }
}

async function handleLogin(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const username = form.get("username");
    const password = form.get("password");

    try {
        const payload = await requestJson("/auth/login", {
            method: "POST",
            body: JSON.stringify({ username, password }),
        });
        setSession(payload.access_token, payload.role, username);
        appendConsole(`Logged in as <strong>${username}</strong> with role <strong>${payload.role}</strong>.`);
    } catch (error) {
        appendConsole(`Login failed: ${error.message}`, "error");
    }
}

async function handleStore(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const password = form.get("password");
    const data = form.get("data");

    try {
        const payload = await requestJson("/storage/store", {
            method: "POST",
            body: JSON.stringify({ password, data }),
        });
        appendConsole(
            `Stored encrypted data in <strong>${payload.file_name}</strong> (${payload.size_bytes} bytes).`
        );
    } catch (error) {
        appendConsole(`Store failed: ${error.message}`, "error");
    }
}

async function handleRetrieve(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const password = form.get("password");

    try {
        const payload = await requestJson("/storage/retrieve", {
            method: "POST",
            body: JSON.stringify({ password }),
        });
        retrievedSecret.textContent = payload.data;
        appendConsole("Retrieved and decrypted the stored secret.");
    } catch (error) {
        retrievedSecret.textContent = "Decryption failed.";
        appendConsole(`Retrieve failed: ${error.message}`, "error");
    }
}

async function loadMetadata() {
    try {
        const payload = await requestJson("/storage/file-metadata");
        metadataOutput.textContent = JSON.stringify(payload, null, 2);
        appendConsole(`Loaded encrypted file metadata for <strong>${getSessionUser()}</strong>.`);
    } catch (error) {
        metadataOutput.textContent = "Unable to load metadata.";
        appendConsole(`Metadata request failed: ${error.message}`, "error");
    }
}

async function loadDashboard() {
    try {
        const payload = await requestJson("/admin/dashboard");
        metricUsers.textContent = payload.total_users;
        metricObjects.textContent = payload.encrypted_objects;
        metricLockouts.textContent = payload.active_lockouts.length;
        dashboardOutput.textContent = JSON.stringify(payload, null, 2);
        appendConsole("Admin dashboard refreshed.");
    } catch (error) {
        dashboardOutput.textContent = "Dashboard unavailable.";
        appendConsole(`Dashboard request failed: ${error.message}`, "warning");
    }
}

async function handleLockout(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const username = form.get("username");
    const password = form.get("password");
    const attempts = Number(form.get("attempts"));

    appendConsole(`Starting lockout simulation for <strong>${username}</strong>.`, "warning");

    for (let index = 0; index < attempts; index += 1) {
        try {
            await requestJson("/auth/login", {
                method: "POST",
                body: JSON.stringify({ username, password }),
            });
            appendConsole(`Unexpected login success during attempt ${index + 1}.`, "warning");
        } catch (error) {
            appendConsole(`Attempt ${index + 1}: ${error.message}`, "warning");
        }
    }
}

document.getElementById("registerForm").addEventListener("submit", handleRegister);
document.getElementById("loginForm").addEventListener("submit", handleLogin);
document.getElementById("storeForm").addEventListener("submit", handleStore);
document.getElementById("retrieveForm").addEventListener("submit", handleRetrieve);
document.getElementById("metadataButton").addEventListener("click", loadMetadata);
document.getElementById("refreshDashboardButton").addEventListener("click", loadDashboard);
document.getElementById("lockoutForm").addEventListener("submit", handleLockout);
document.getElementById("clearSessionButton").addEventListener("click", () => {
    clearSession();
    appendConsole("Cleared the browser session state.");
});

updateSessionView();
