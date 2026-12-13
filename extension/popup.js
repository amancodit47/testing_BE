import { normalizeCheckBeforeTarget } from "./check-before.mjs";

document.addEventListener("DOMContentLoaded", async () => {
    const $ = (id) => document.getElementById(id);
    const safeOrigin = (raw) => {
        try {
            const u = new URL(raw);
            return ["http:", "https:"].includes(u.protocol) ? u.origin : "Browser internal page";
        } catch {
            return "Website unavailable";
        }
    };
    const formatShortTime = (iso) => {
        if (!iso) return "Not synced yet";
        const d = new Date(iso);
        return Number.isNaN(d.valueOf()) ? "Not synced yet" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    };

    async function checkBackendHealth() {
        try {
            const stored = await chrome.storage.sync.get("spotFakeApiUrl");
            const base = stored.spotFakeApiUrl || "http://127.0.0.1:8000";
            const u = new URL(base);
            if (!["https:"].includes(u.protocol) && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return false;
            const response = await fetch(`${u.origin}/health`, { signal: AbortSignal.timeout(3000) });
            const body = await response.json();
            return response.ok && body?.status === "healthy";
        } catch {
            return false;
        }
    }

    function renderTabResult(item) {
        if (!item) return;
        const level = String(item.risk_level || "UNKNOWN").toUpperCase();
        const prob = Number.isFinite(item.phishing_probability) ? ` · ${Math.round(item.phishing_probability * 100)}% ML` : "";
        $("riskLevel").textContent = item.risk_points == null ? level : `${level} · ${item.risk_points} pts${prob}`;
        $("riskLevel").className = `popup-risk risk-${level.toLowerCase()}`;
        $("riskMessage").textContent = Array.isArray(item.reasons) && item.reasons.length
            ? item.reasons.join(" ")
            : level === "LOW"
                ? "No phishing or suspicious signals detected."
                : "No explanation is available for this result.";
    }

    async function loadSummary() {
        const summary = await chrome.runtime.sendMessage({ type: "GET_EXTENSION_SUMMARY" }).catch(() => null);
        if (summary?.success) {
            $("versionLabel").textContent = `v${summary.version} · Browser protection`;
            $("toggleProtection").checked = summary.settings.protectionEnabled;
            $("policySelect").value = summary.settings.policyMode;
            $("protectionBadge").textContent = summary.settings.protectionEnabled ? "Active" : "Paused";
            $("protectionBadge").className = `badge-pill ${summary.settings.protectionEnabled ? "badge-active" : "badge-paused"}`;
            $("statScans").textContent = String(summary.stats?.scansCount ?? 0);
            $("statBlocked").textContent = String(summary.stats?.threatsBlockedCount ?? 0);
            $("statRules").textContent = String(summary.activeRulesCount ?? 0);
            $("syncStatus").textContent = formatShortTime(summary.stats?.lastSyncAt || summary.stats?.lastHeartbeatAt);
            if (summary.settings.dashboardUrl) {
                $("openDashboardLink").href = summary.settings.dashboardUrl;
            }
        }
    }

    $("toggleProtection").addEventListener("change", async (event) => {
        const enabled = event.target.checked;
        await chrome.runtime.sendMessage({ type: "SET_PROTECTION_SETTINGS", protectionEnabled: enabled }).catch(() => {});
        await loadSummary();
    });

    $("policySelect").addEventListener("change", async (event) => {
        await chrome.runtime.sendMessage({ type: "SET_PROTECTION_SETTINGS", policyMode: event.target.value }).catch(() => {});
        await loadSummary();
    });

    $("syncNowButton").addEventListener("click", async () => {
        const btn = $("syncNowButton");
        btn.disabled = true;
        $("checkBeforeStatus").textContent = "Synchronizing threat cache and heartbeat…";
        try {
            const res = await chrome.runtime.sendMessage({ type: "SYNC_WORKSPACE_NOW" });
            if (res?.success && res.heartbeat) {
                $("checkBeforeStatus").textContent = `Synced (${res.syncResult?.accepted ?? 0} threat entries).`;
            } else {
                $("checkBeforeStatus").textContent = "Backend unreachable; local protection stays active.";
            }
            await loadSummary();
        } finally {
            btn.disabled = false;
        }
    });

    const checkForm = $("checkBeforeForm");
    checkForm.addEventListener("submit", async event => {
        event.preventDefault();
        const input = $("checkBeforeUrl");
        const status = $("checkBeforeStatus");
        const button = $("checkBeforeButton");
        const target = normalizeCheckBeforeTarget(input.value);
        if (!target) {
            status.textContent = "Enter a valid HTTP or HTTPS URL without embedded credentials.";
            input.setAttribute("aria-invalid", "true");
            input.focus();
            return;
        }
        input.removeAttribute("aria-invalid");
        button.disabled = true;
        status.textContent = "Opening protected check page…";
        try {
            const response = await chrome.runtime.sendMessage({ type: "CREATE_CHECK_BEFORE", targetUrl: target });
            if (!response?.success) throw new Error(response?.error || "Could not start the destination check.");
            window.close();
        } catch (error) {
            status.textContent = error.message || "Could not start the destination check.";
            button.disabled = false;
        }
    });

    try {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0];
        $("currentUrl").textContent = tab?.url ? safeOrigin(tab.url) : "Unable to detect current tab";
        const state = await chrome.storage.local.get("spotFakeResults");
        renderTabResult(tab?.id === undefined ? null : state.spotFakeResults?.[String(tab.id)]);

        $("rescanTabButton").addEventListener("click", async () => {
            if (!tab?.id) return;
            const btn = $("rescanTabButton");
            btn.disabled = true;
            btn.textContent = "Scanning…";
            try {
                const res = await chrome.runtime.sendMessage({ type: "RESCAN_TAB", tabId: tab.id });
                if (res?.success && res.result) {
                    renderTabResult(res.result);
                    await loadSummary();
                } else {
                    $("riskMessage").textContent = res?.error || "Unable to scan this tab.";
                }
            } finally {
                btn.disabled = false;
                btn.textContent = "Rescan tab";
            }
        });

        const online = await checkBackendHealth();
        $("backendStatus").textContent = online ? "Online & Ready" : "Offline";
        $("backendStatus").className = `status-value ${online ? "online" : "offline"}`;
        await loadSummary();
    } catch {
        $("protectionBadge").textContent = "Error";
        $("protectionBadge").className = "badge-pill badge-offline";
        $("backendStatus").textContent = "Unavailable";
        $("riskLevel").textContent = "Unavailable";
        $("riskMessage").textContent = "Try reloading the extension from chrome://extensions.";
    }
});
