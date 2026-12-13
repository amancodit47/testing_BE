"use strict";

const DEFAULT_API_URL = "http://127.0.0.1:8000";
const DEFAULT_DASHBOARD_URL = "http://localhost:5173";

const apiUrlInput = document.getElementById("apiUrl");
const dashboardUrlInput = document.getElementById("dashboardUrl");
const protectionEnabledInput = document.getElementById("protectionEnabled");
const autoScanInput = document.getElementById("autoScan");
const notificationsEnabledInput = document.getElementById("notificationsEnabled");
const policyModeSelect = document.getElementById("policyMode");
const excludePrivateNetworksInput = document.getElementById("excludePrivateNetworks");
const status = document.getElementById("status");
const syncResultStatus = document.getElementById("syncResultStatus");

function formatTime(iso) {
    if (!iso) return "Not yet";
    const d = new Date(iso);
    return Number.isNaN(d.valueOf()) ? "Not yet" : d.toLocaleString();
}

async function refreshTelemetry() {
    try {
        const summary = await chrome.runtime.sendMessage({ type: "GET_EXTENSION_SUMMARY" });
        if (!summary?.success) return;
        document.getElementById("telVersion").textContent = `v${summary.version}`;
        document.getElementById("telHeartbeat").textContent = formatTime(summary.stats?.lastHeartbeatAt);
        document.getElementById("telSync").textContent = formatTime(summary.stats?.lastSyncAt);
        document.getElementById("telRules").textContent = String(summary.activeRulesCount ?? 0);
        document.getElementById("telCached").textContent = String(summary.cachedThreatsCount ?? 0);
        document.getElementById("telScans").textContent = String(summary.stats?.scansCount ?? 0);

        protectionEnabledInput.checked = summary.settings.protectionEnabled;
        autoScanInput.checked = summary.settings.autoScan;
        notificationsEnabledInput.checked = summary.settings.notificationsEnabled;
        policyModeSelect.value = summary.settings.policyMode;
        excludePrivateNetworksInput.checked = summary.settings.excludePrivateNetworks;
        dashboardUrlInput.value = summary.settings.dashboardUrl || DEFAULT_DASHBOARD_URL;
    } catch {
        document.getElementById("telemetryNote").textContent = "Could not reach extension service worker.";
    }
}

chrome.storage.sync.get([
    "spotFakeApiUrl",
    "spotFakeDashboardUrl",
    "spotFakeExcludePrivateNetworks",
    "spotFakeProtectionEnabled",
    "spotFakeAutoScan",
    "spotFakeNotificationsEnabled",
    "spotFakePolicyMode"
]).then((stored) => {
    apiUrlInput.value = stored.spotFakeApiUrl || DEFAULT_API_URL;
    dashboardUrlInput.value = stored.spotFakeDashboardUrl || DEFAULT_DASHBOARD_URL;
    excludePrivateNetworksInput.checked = stored.spotFakeExcludePrivateNetworks === true;
    protectionEnabledInput.checked = stored.spotFakeProtectionEnabled !== false;
    autoScanInput.checked = stored.spotFakeAutoScan !== false;
    notificationsEnabledInput.checked = stored.spotFakeNotificationsEnabled !== false;
    policyModeSelect.value = ["strict_block", "warn_confirm", "advisory"].includes(stored.spotFakePolicyMode)
        ? stored.spotFakePolicyMode
        : "strict_block";
});

refreshTelemetry();

document.getElementById("syncNowBtn").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    syncResultStatus.textContent = "Sending heartbeat & syncing cache…";
    try {
        const res = await chrome.runtime.sendMessage({ type: "SYNC_WORKSPACE_NOW" });
        if (res?.success && res.heartbeat) {
            syncResultStatus.textContent = `Connected! Synced ${res.syncResult?.accepted ?? 0} threat entries.`;
        } else {
            syncResultStatus.textContent = "Backend unreachable. Check the Backend API URL below.";
        }
        await refreshTelemetry();
    } catch {
        syncResultStatus.textContent = "Sync failed.";
    } finally {
        btn.disabled = false;
    }
});

const developerTest = document.getElementById("developerTest");
const developerTestStatus = document.getElementById("developerTestStatus");
chrome.management?.getSelf?.(self => {
    if (chrome.runtime.lastError || self?.installType !== "development") return;
    developerTest.hidden = false;
});
document.getElementById("runDeveloperTest").addEventListener("click", async event => {
    const button = event.currentTarget;
    button.disabled = true;
    developerTestStatus.textContent = "Checking the local backend and starting the isolated test tab…";
    try {
        const result = await chrome.runtime.sendMessage({ type: "RUN_DNR_INTEGRATION_TEST" });
        if (!result?.success) throw new Error(result?.error || "The integration test could not start.");
        developerTestStatus.textContent = "Test tab opened. It should display a pass result after Chrome redirects the reserved .invalid navigation.";
    } catch (error) {
        developerTestStatus.textContent = error.message || "The integration test could not start.";
    } finally {
        button.disabled = false;
    }
});

document.getElementById("settingsForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
        const parsedApi = new URL(apiUrlInput.value.trim());
        const localApi = ["localhost", "127.0.0.1", "[::1]"].includes(parsedApi.hostname);
        if (!["http:", "https:"].includes(parsedApi.protocol) || (parsedApi.protocol !== "https:" && !localApi)) {
            throw new Error("Use HTTPS, or HTTP for a local development backend.");
        }
        const parsedDash = new URL(dashboardUrlInput.value.trim() || DEFAULT_DASHBOARD_URL);
        if (!["http:", "https:"].includes(parsedDash.protocol)) {
            throw new Error("Enter a valid Dashboard URL.");
        }
        await chrome.storage.sync.set({
            spotFakeApiUrl: parsedApi.origin,
            spotFakeDashboardUrl: parsedDash.origin,
            spotFakeExcludePrivateNetworks: excludePrivateNetworksInput.checked,
            spotFakeProtectionEnabled: protectionEnabledInput.checked,
            spotFakeAutoScan: autoScanInput.checked,
            spotFakeNotificationsEnabled: notificationsEnabledInput.checked,
            spotFakePolicyMode: policyModeSelect.value
        });
        apiUrlInput.value = parsedApi.origin;
        dashboardUrlInput.value = parsedDash.origin;
        status.textContent = "Settings saved and synchronized.";
        await refreshTelemetry();
    } catch (err) {
        status.textContent = err?.message || "Enter a valid HTTP or HTTPS URL.";
    }
});
