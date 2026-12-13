const params = new URLSearchParams(window.location.search);

const domain = params.get("domain") || "Unknown";
const domainAge = params.get("domainAge") || "Unknown";
const domainRisk = params.get("domainRisk") || "UNKNOWN";
const url = params.get("url") || "";
const score = params.get("score");
const level = (params.get("level") || "HIGH").toUpperCase();
const reasonsParam = params.get("reasons");

const container = document.getElementById("blockedContainer");
const severityBadge = document.getElementById("severityBadge");
const pageTitle = document.getElementById("pageTitle");
const pageSubtitle = document.getElementById("pageSubtitle");
const domainElement = document.getElementById("domain");
const domainAgeElement = document.getElementById("domainAge");
const domainRiskElement = document.getElementById("domainRisk");
const urlElement = document.getElementById("url");
const scoreElement = document.getElementById("score");
const reasonsContainer = document.getElementById("reasons");
const paramsRuleId = params.get("ruleId");

const newTabButton = document.getElementById("newTabButton");
const dashboardButton = document.getElementById("dashboardButton");
const continueButton = document.getElementById("continueButton");
const continueWarning = document.getElementById("continueWarning");
const developerTestToken = params.get("diagnosticTest");
const checkBeforeToken = params.get("checkBefore");

function applySeverityTheme(sev) {
    if (sev === "MEDIUM") {
        container.classList.add("severity-medium");
        severityBadge.textContent = "MEDIUM RISK WARNING";
        pageTitle.textContent = "Suspicious Website Warning";
        pageSubtitle.textContent = "This website exhibited suspicious signals. Proceed with caution or return to safety.";
    } else {
        container.classList.remove("severity-medium");
        severityBadge.textContent = "HIGH RISK BLOCKED";
        pageTitle.textContent = "Dangerous Website Blocked";
        pageSubtitle.textContent = "Spot the Fake blocked this destination due to high-confidence phishing or credential-theft indicators.";
    }
}

if (developerTestToken) {
    document.querySelectorAll(".blocked-container > :not(#developerTestPanel)").forEach(element => { element.hidden = true; });
    const panel = document.getElementById("developerTestPanel");
    const status = document.getElementById("developerTestStatus");
    const close = document.getElementById("developerTestClose");
    panel.hidden = false;
    async function waitForTestStatus() {
        for (let attempt = 0; attempt < 20; attempt += 1) {
            const result = await chrome.runtime.sendMessage({ type: "GET_DNR_TEST_STATUS", token: developerTestToken });
            if (!result?.success || result.status !== "running") return result;
            await new Promise(resolve => setTimeout(resolve, 100));
        }
        return { success: false };
    }
    waitForTestStatus().then(result => {
        status.textContent = result?.success && result.status === "passed" && result.ruleRemoved
            ? "PASS: Chrome redirected the .invalid main-frame request and the session DNR rule was removed and verified."
            : "The test redirect arrived, but rule removal could not be verified. Inspect the extension service worker logs.";
        document.getElementById("developerTestTitle").textContent = result?.success && result.status === "passed" && result.ruleRemoved
            ? "Chrome runtime test passed"
            : "Chrome runtime test needs inspection";
    }).catch(() => { status.textContent = "Could not read the test result from the service worker."; });
    close.addEventListener("click", () => chrome.runtime.sendMessage({ type: "CLEANUP_DNR_TEST", token: developerTestToken }));
} else {
    applySeverityTheme(level);

    let threatRuleId = paramsRuleId;
    let checkBeforeTarget = "";
    if (!threatRuleId && !checkBeforeToken && !url) continueButton.hidden = true;

    if (checkBeforeToken) {
        continueButton.disabled = true;
        pageSubtitle.textContent = "Spot the Fake confirmed this destination as a high-confidence threat before opening it.";
        chrome.runtime.sendMessage({ type: "GET_CHECK_BEFORE_WARNING", reference: checkBeforeToken }).then(response => {
            if (!response?.success) {
                urlElement.textContent = "Destination details are unavailable.";
                scoreElement.textContent = "Risk Level: UNKNOWN";
                continueButton.hidden = true;
                return;
            }
            checkBeforeTarget = response.targetAvailable ? "session-bound" : "";
            continueButton.disabled = false;
            urlElement.textContent = response.displayUrl;
            domainElement.textContent = response.hostname;
            scoreElement.textContent = `Risk Level: HIGH | Risk Points: ${response.risk_points}`;
            reasonsContainer.replaceChildren();
            for (const reason of response.reasons) {
                const item = document.createElement("li");
                item.textContent = reason;
                reasonsContainer.appendChild(item);
            }
        }).catch(() => {
            urlElement.textContent = "Destination details are unavailable.";
            scoreElement.textContent = "Risk Level: UNKNOWN";
            continueButton.hidden = true;
        });
    }

    async function loadCachedThreat() {
        if (!threatRuleId) return;
        try {
            const response = await chrome.runtime.sendMessage({
                type: "GET_BLOCKED_THREAT",
                ruleId: threatRuleId
            });
            const threat = response?.threat;
            if (!response?.success || !threat) return;
            applySeverityTheme(String(threat.risk_level || "HIGH").toUpperCase());
            const displayUrl = threat.kind === "url" ? threat.url : `${threat.url} (domain-wide protection)`;
            urlElement.textContent = displayUrl;
            domainElement.textContent = threat.kind === "domain" ? threat.url : new URL(threat.url).hostname;
            scoreElement.textContent = `Risk Level: ${threat.risk_level} | Risk Points: ${threat.risk_points}`;
            reasonsContainer.replaceChildren();
            for (const reason of threat.reasons || []) {
                const item = document.createElement("li");
                item.textContent = reason;
                reasonsContainer.appendChild(item);
            }
            if (!threat.reasons?.length) {
                const item = document.createElement("li");
                item.textContent = "The detection service confirmed this threat with high confidence.";
                reasonsContainer.appendChild(item);
            }
            if (threat.kind !== "url") continueButton.hidden = true;
            return threat;
        } catch (error) {
            console.warn("[Spot the Fake] Could not load threat details:", error);
        }
    }

    domainElement.textContent = domain || (url ? (() => { try { return new URL(url).hostname; } catch { return "Unknown"; } })() : "Unknown");
    domainAgeElement.textContent = domainAge === "Unknown" ? "Unknown" : `${domainAge} days`;
    domainRiskElement.textContent = domainRisk;
    urlElement.textContent = url || "Unknown URL";
    scoreElement.textContent = `Risk Level: ${level} | Risk Points: ${score || "N/A"}`;

    let reasons = [];
    try {
        reasons = reasonsParam ? JSON.parse(reasonsParam) : [];
    } catch { /* fallback below */ }

    reasonsContainer.replaceChildren();
    if (!Array.isArray(reasons) || reasons.length === 0) {
        const item = document.createElement("li");
        item.textContent = "The website exceeded the configured security threshold.";
        reasonsContainer.appendChild(item);
    } else {
        reasons.forEach((reason) => {
            const item = document.createElement("li");
            item.textContent = String(reason);
            reasonsContainer.appendChild(item);
        });
    }

    newTabButton.addEventListener("click", () => {
        if (checkBeforeToken) {
            void chrome.runtime.sendMessage({ type: "LEAVE_CHECK_BEFORE", reference: checkBeforeToken });
            return;
        }
        chrome.tabs.create({ url: "chrome://newtab/" });
    });

    dashboardButton.addEventListener("click", async () => {
        const stored = await chrome.storage.sync.get("spotFakeDashboardUrl").catch(() => ({}));
        const dashUrl = stored.spotFakeDashboardUrl || "http://localhost:5173";
        chrome.tabs.create({ url: dashUrl });
    });

    loadCachedThreat().then(threat => {
        if (threat?.kind === "url") {
            continueButton.dataset.targetUrl = threat.url;
        }
    });

    continueButton.addEventListener("click", async () => {
        const targetUrl = checkBeforeToken ? checkBeforeTarget : (continueButton.dataset.targetUrl || url);
        if (!targetUrl || (!threatRuleId && !checkBeforeToken && !url)) {
            continueWarning.textContent = "The original website URL is unavailable.";
            continueWarning.classList.add("visible");
            return;
        }

        if (!continueButton.dataset.confirmed) {
            continueButton.dataset.confirmed = "true";
            continueButton.textContent = "Confirm Continue";
            continueWarning.textContent =
                "Warning: continuing may expose you to phishing, malware, or credential theft. Click Confirm Continue only if you trust this destination.";
            continueWarning.classList.add("visible");
            return;
        }

        continueButton.disabled = true;
        continueButton.textContent = "Opening site…";

        try {
            if (!threatRuleId && !checkBeforeToken && url) {
                window.location.href = url;
                return;
            }
            const response = await chrome.runtime.sendMessage({
                type: checkBeforeToken ? "ALLOW_CHECK_BEFORE_ONCE" : "ALLOW_ONCE",
                url: targetUrl,
                ruleId: threatRuleId,
                reference: checkBeforeToken
            });

            if (!response || response.success !== true) {
                throw new Error(response?.error || "Could not continue to the website.");
            }
        } catch {
            continueButton.disabled = false;
            continueButton.textContent = "Confirm Continue";
            continueWarning.textContent = "Could not open the website. Please try again.";
            continueWarning.classList.add("visible");
        }
    });
}
