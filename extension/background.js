/**
 * PhishGuard AI - Background Service Worker (Manifest V3)
 * Orchestrates API communication, auth, badge state, caching, and prevention event reporting.
 * Compliant with SRS v1.1 Section 3 (Chrome Extension functional requirements).
 */

const DEFAULT_API_BASE_URL = "http://localhost:8000";
const STORAGE_KEYS = {
  AUTH_TOKEN: "phishguard_auth_token",
  TOKEN_EXPIRY: "phishguard_token_expiry",
  API_BASE_URL: "phishguard_api_base_url",
};

const urlVerdictCache = new Map();

// Sensitive query params to redact before sending to backend (SRS 3.11)
const SENSITIVE_PARAMS = [
  "token", "access_token", "refresh_token", "password", "session",
  "api_key", "secret", "authorization",
];

// ---- Auth helpers ----
async function getApiBaseUrl() {
  const result = await chrome.storage.local.get(STORAGE_KEYS.API_BASE_URL);
  return result[STORAGE_KEYS.API_BASE_URL] || DEFAULT_API_BASE_URL;
}

async function getAuthToken() {
  const result = await chrome.storage.local.get([
    STORAGE_KEYS.AUTH_TOKEN,
    STORAGE_KEYS.TOKEN_EXPIRY,
  ]);
  const token = result[STORAGE_KEYS.AUTH_TOKEN];
  const expiry = result[STORAGE_KEYS.TOKEN_EXPIRY];
  if (!token) return null;
  if (expiry && Date.now() > expiry) {
    await clearAuthToken();
    return null;
  }
  return token;
}

async function setAuthToken(token, expiresInSeconds) {
  const expiry = expiresInSeconds ? Date.now() + expiresInSeconds * 1000 : null;
  await chrome.storage.local.set({
    [STORAGE_KEYS.AUTH_TOKEN]: token,
    [STORAGE_KEYS.TOKEN_EXPIRY]: expiry,
  });
}

async function clearAuthToken() {
  await chrome.storage.local.remove([STORAGE_KEYS.AUTH_TOKEN, STORAGE_KEYS.TOKEN_EXPIRY]);
}

async function getAuthHeaders() {
  const token = await getAuthToken();
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  return headers;
}

// ---- URL redaction (SRS 3.11) ----
function redactUrl(url) {
  try {
    const parsed = new URL(url);
    parsed.protocol = parsed.protocol.toLowerCase();
    parsed.hostname = parsed.hostname.toLowerCase();
    if ((parsed.protocol === "http:" && parsed.port === "80") ||
        (parsed.protocol === "https:" && parsed.port === "443")) {
      parsed.port = "";
    }
    for (const param of SENSITIVE_PARAMS) {
      if (parsed.searchParams.has(param)) {
        parsed.searchParams.set(param, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch (e) {
    return url;
  }
}

// ---- Scan API (SRS 3.2) ----
async function scanUrlWithBackend(url, isPrefetch = false) {
  // Skip non-HTTP(S) URLs early - prevents 422 errors from chrome://, about:blank, file:// URLs
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    console.debug("[PhishGuard] Skipping non-HTTP(S) URL:", url);
    return null;
  }

  const apiBase = await getApiBaseUrl();
  const redactedUrl = redactUrl(url);
  const headers = await getAuthHeaders();

  // Validate redacted URL
  if (!redactedUrl || (!redactedUrl.startsWith("http://") && !redactedUrl.startsWith("https://"))) {
    console.warn("[PhishGuard] Invalid redacted URL:", redactedUrl);
    return null;
  }

  // Check in-memory service worker cache first (<1ms)
  if (urlVerdictCache.has(redactedUrl)) {
    return urlVerdictCache.get(redactedUrl);
  }

  try {
    const response = await fetch(apiBase + "/api/v1/scan/url", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({
        url: redactedUrl,
        source: "CHROME_EXTENSION",
        is_prefetch: isPrefetch
      })
    });

    if (!response.ok) {
      const errorText = await response.text().catch(() => "");
      console.warn("[PhishGuard] Backend scan failed with status: " + response.status, errorText);
      return null;
    }

    const verdict = await response.json();
    if (!verdict || !verdict.verdict) {
      return {
        verdict: "UNKNOWN",
        risk_score: 0,
        scan_id: "scan-" + Date.now(),
        layer_reached: "UNKNOWN",
        evidence: { reasons: [] }
      };
    }

    urlVerdictCache.set(redactedUrl, verdict);
    return verdict;
  } catch (err) {
    console.error("[PhishGuard] Network error during scan:", err);
    return null;
  }
}async function recordPreventionEvent(scanId, action, status = "completed") {
  const apiBase = await getApiBaseUrl();
  const headers = await getAuthHeaders();
  headers["Content-Type"] = "application/json";

  try {
    const response = await fetch(apiBase + "/api/v1/prevention-events", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({
        scan_id: scanId,
        action: action,
        status: status,
      }),
    });
    return response.ok;
  } catch (err) {
    console.error("[PhishGuard] Failed to record prevention event:", err);
    return false;
  }
}

// ---- Extension badge (SRS 3.8) ----
function updateBadge(tabId, verdict) {
  if (!verdict) {
    chrome.action.setBadgeText({ tabId: tabId, text: "" });
    return;
  }
  const v = verdict.verdict || "UNKNOWN";
  if (v === "PHISHING") {
    chrome.action.setBadgeText({ tabId: tabId, text: "BLOCK" });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: "#E53E3E" });
  } else if (v === "SUSPICIOUS") {
    chrome.action.setBadgeText({ tabId: tabId, text: "WARN" });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: "#DD6B20" });
  } else if (v === "SAFE") {
    chrome.action.setBadgeText({ tabId: tabId, text: "SAFE" });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: "#38A169" });
  } else {
    chrome.action.setBadgeText({ tabId: tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: "#64748B" });
  }
}

// ---- Navigation handling (SRS 3.2) ----
async function handleNavigation(tabId, url, isPrefetch = false) {
  if (!url || !(url.startsWith("http://") || url.startsWith("https://"))) return;

  const verdict = await scanUrlWithBackend(url, isPrefetch);
  if (!verdict) {
    updateBadge(tabId, { verdict: "UNKNOWN" });
    chrome.tabs.sendMessage(tabId, {
      action: "RENDER_UNKNOWN_STATE",
      scan_id: "unknown-" + Date.now(),
    }).catch(() => {});
    return;
  }

  updateBadge(tabId, verdict);

  if (verdict.verdict === "PHISHING") {
    chrome.tabs.sendMessage(tabId, { action: "RENDER_BLOCK_SCREEN", verdict }).catch(() => {});
    await recordPreventionEvent(verdict.scan_id, "BLOCKED");
  } else if (verdict.verdict === "SUSPICIOUS") {
    await recordPreventionEvent(verdict.scan_id, "WARNED");
  } else {
    await recordPreventionEvent(verdict.scan_id, "FAILED");
  }
}

// ---- Listeners: top-level navigation ----
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && tab.url && tab.url.startsWith("http")) {
    await handleNavigation(tabId, tab.url, false);
  }
});

// ---- Listeners: SPA route changes (SRS 3.2) ----
chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
  if (details.url && details.url.startsWith("http")) {
    await handleNavigation(details.tabId, details.url, false);
  }
});

chrome.webNavigation.onReferenceFragmentUpdated.addListener(async (details) => {
  if (details.url && details.url.startsWith("http")) {
    await handleNavigation(details.tabId, details.url, false);
  }
});

// ---- Message listener from content.js and popup.js ----
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "PREFETCH_URL") {
    scanUrlWithBackend(message.url, true).then((verdict) => {
      sendResponse({ status: "ok", verdict: verdict });
    });
    return true;
  }

  if (message.action === "GET_CURRENT_STATUS") {
    (async () => {
      const tabUrl = message.url;
      const verdict = urlVerdictCache.get(tabUrl) || null;
      sendResponse({ verdict: verdict });
    })();
    return true;
  }

  if (message.action === "CHECK_PAGE") {
    (async () => {
      const tabId = sender.tab ? sender.tab.id : null;
      const verdict = await scanUrlWithBackend(message.url, false);
      if (tabId && verdict) {
        updateBadge(tabId, verdict);
        if (verdict.verdict === "PHISHING") {
          await recordPreventionEvent(verdict.scan_id, "BLOCKED");
        } else if (verdict.verdict === "SUSPICIOUS") {
          await recordPreventionEvent(verdict.scan_id, "WARNED");
        }
      }
      sendResponse({ verdict: verdict });
    })();
    return true;
  }

  if (message.action === "SET_AUTH_TOKEN") {
    (async () => {
      await setAuthToken(message.token, message.expires_in);
      sendResponse({ success: true });
    })();
    return true;
  }

  if (message.action === "CLEAR_AUTH_TOKEN") {
    (async () => {
      await clearAuthToken();
      sendResponse({ success: true });
    })();
    return true;
  }

  if (message.action === "GET_AUTH_STATE") {
    (async () => {
      const token = await getAuthToken();
      sendResponse({ is_authenticated: !!token });
    })();
    return true;
  }

  if (message.action === "PAIR_EXTENSION") {
    (async () => {
      // Guarantee a response even if something hangs or throws
      let responded = false;
      const safeRespond = (payload) => {
        if (!responded) { responded = true; sendResponse(payload); }
      };
      const fallback = setTimeout(() => {
        safeRespond({ success: false, error: "Pairing timed out. Is the backend running on :8000?" });
      }, 15000);
      try {
        const apiBase = await getApiBaseUrl();
        console.log("[PhishGuard] Pairing with code", message.code, "against", apiBase);
        const resp = await fetch(apiBase + "/api/v1/extension/pair", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: message.code }),
        });
        let data = {};
        try { data = await resp.json(); } catch (e) {
          safeRespond({ success: false, error: "Backend returned non-JSON (HTTP " + resp.status + "). Is uvicorn running?" });
          clearTimeout(fallback);
          return;
        }
        if (!resp.ok) {
          safeRespond({ success: false, error: data.detail || ("Pairing failed (HTTP " + resp.status + ")") });
          clearTimeout(fallback);
          return;
        }
        await setAuthToken(data.access_token, data.expires_in);
        console.log("[PhishGuard] Paired successfully, user:", data.user_id);
        clearTimeout(fallback);
        safeRespond({ success: true, user_id: data.user_id });
      } catch (err) {
        console.error("[PhishGuard] Pair error:", err);
        clearTimeout(fallback);
        safeRespond({ success: false, error: String(err && err.message || err) });
      }
    })();
    return true;
  }

  if (message.action === "GET_ACCOUNT_INFO") {
    (async () => {
      let responded = false;
      const safeRespond = (payload) => {
        if (!responded) { responded = true; sendResponse(payload); }
      };
      const fallback = setTimeout(() => safeRespond({ email: null, role: null }), 8000);
      try {
        const apiBase = await getApiBaseUrl();
        const token = await getAuthToken();
        if (!token) { clearTimeout(fallback); safeRespond({ email: null, role: null }); return; }
        const resp = await fetch(apiBase + "/api/v1/user/me", {
          headers: await getAuthHeaders(),
        });
        if (resp.ok) {
          const me = await resp.json();
          clearTimeout(fallback);
          safeRespond({ email: me.email, role: me.role });
        } else {
          clearTimeout(fallback);
          safeRespond({ email: null, role: null });
        }
      } catch (e) {
        clearTimeout(fallback);
        safeRespond({ email: null, role: null });
      }
    })();
    return true;
  }

  return false;
});

