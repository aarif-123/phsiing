// PhishGuard AI - Optimized API Client (SRS 4.2-4.8)
// Calls FastAPI backend with Supabase JWT as Bearer token

async function apiRequest(path, options = {}, handleAuthRedirect = true) {
  const token = await getAuthToken();
  const headers = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: "Bearer " + token } : {}),
    ...options.headers,
  };

  const response = await fetch(CONFIG.API_BASE_URL + path, {
    ...options,
    headers: headers,
  });

  if ((response.status === 401 || response.status === 403) && handleAuthRedirect) {
    window.location.href = "index.html";
    throw new Error("Authentication required");
  }

  if (!response.ok) {
    const errorText = await response.text().catch(() => "");
    throw new Error(errorText || `Request failed: ${response.status}`);
  }

  if (response.status === 204) return null;
  return response.json();
}

// ---- Scans (SRS 4.2, 4.3, 4.4) ----
async function listScans(limit = 50, offset = 0) {
  return apiRequest(`/api/v1/user/scans?limit=${limit}&offset=${offset}`, {
    method: "GET",
  });
}

async function getScanDetail(scanId) {
  try {
    // Try primary user-scoped scan detail endpoint first
    return await apiRequest(`/api/v1/user/scans/${encodeURIComponent(scanId)}`, {
      method: "GET",
    });
  } catch (err) {
    // Fallback to general scans endpoint if user-scoped route is unavailable
    try {
      return await apiRequest(`/api/v1/scans/${encodeURIComponent(scanId)}`, {
        method: "GET",
      });
    } catch (fallbackErr) {
      throw err; // Throw original or fallback error cleanly without fetching 500 records
    }
  }
}

// ---- Reports (SRS 4.6, 4.7) ----
async function listReports() {
  return apiRequest("/api/v1/user/reports", { method: "GET" });
}

async function submitReport(scanId, comment) {
  return apiRequest("/api/v1/user/reports", {
    method: "POST",
    body: JSON.stringify({ scan_id: scanId, comment }),
  });
}

// ---- Email Scan (SRS 6.2 - four-layer pipeline, email content analysis) ----
async function scanEmail(emailData) {
  return apiRequest("/api/v1/scan/email", {
    method: "POST",
    body: JSON.stringify(emailData),
  });
}

// ---- Preferences (SRS 4.5) ----
async function getPreferences() {
  // Backend extracts user identity securely from Bearer JWT token
  return apiRequest("/api/v1/user/preferences", {
    method: "GET",
  });
}

async function savePreferences(prefs) {
  return apiRequest("/api/v1/user/preferences", {
    method: "POST",
    body: JSON.stringify(prefs),
  });
}

// ---- Current user profile (role detection: USER vs ADMIN) ----
async function getMyProfile() {
  return apiRequest("/api/v1/user/me", { method: "GET" });
}

async function isAdmin() {
  try {
    const profile = await getMyProfile();
    return profile && profile.role === "ADMIN";
  } catch (e) {
    return false;
  }
}

// ---- Admin endpoints (SRS 5.x) ----
async function adminOverview() {
  return apiRequest("/api/v1/admin/overview", { method: "GET" });
}

async function adminPendingReports() {
  return apiRequest("/api/v1/admin/reports", { method: "GET" });
}

async function adminPolicies() {
  return apiRequest("/api/v1/admin/policies", { method: "GET" });
}

async function adminCreatePolicy(policy) {
  return apiRequest("/api/v1/admin/policies", {
    method: "POST",
    body: JSON.stringify(policy),
  });
}

async function adminReviewReport(reportId, decision, reason) {
  return apiRequest(`/api/v1/admin/reports/${encodeURIComponent(reportId)}`, {
    method: "PATCH",
    body: JSON.stringify({ decision, reason }),
  });
}