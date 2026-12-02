/**
 * PhishGuard AI - Popup Script
 * Reads active tab URL, queries background worker / API, and populates scorecard.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const currentUrlEl = document.getElementById("current-url");
  const verdictBadgeEl = document.getElementById("badge-verdict");
  const riskScoreEl = document.getElementById("risk-score");
  const securityGradeEl = document.getElementById("security-grade");
  const evidenceContainerEl = document.getElementById("evidence-container");
  const layerInfoEl = document.getElementById("layer-info");
  const latencyInfoEl = document.getElementById("latency-info");

  // Get active tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) {
    currentUrlEl.textContent = "No active page found";
    return;
  }

  currentUrlEl.textContent = tab.url;

  // Ask background worker for cached verdict or trigger fresh scan
  chrome.runtime.sendMessage({ action: "CHECK_PAGE", url: tab.url }, (response) => {
    if (!response || !response.verdict) {
      verdictBadgeEl.textContent = "OFFLINE";
      verdictBadgeEl.className = "badge-verdict badge-unknown";
      return;
    }

    const v = response.verdict;
    renderVerdict(v);
  });

  function renderVerdict(v) {
    const riskPercent = (v.risk_score * 100).toFixed(1);
    riskScoreEl.textContent = `${riskPercent}%`;

    // Grade calculation
    let grade = "A+";
    let badgeClass = "badge-benign";

    if (v.verdict === "PHISHING") {
      grade = "F";
      badgeClass = "badge-phishing";
    } else if (v.verdict === "SUSPICIOUS") {
      grade = "C";
      badgeClass = "badge-suspicious";
    } else if (v.risk_score > 0.05) {
      grade = "A";
    }

    verdictBadgeEl.textContent = v.verdict;
    verdictBadgeEl.className = `badge-verdict ${badgeClass}`;
    securityGradeEl.textContent = grade;

    // Render reasons
    const reasons = v.evidence.reasons || [];
    if (reasons.length > 0) {
      evidenceContainerEl.innerHTML = `<ul>${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`;
    } else {
      evidenceContainerEl.innerHTML = `<p class="empty-msg">No threat indicators found. Page verified safe.</p>`;
    }

    layerInfoEl.textContent = `Layer: ${v.layer_reached}`;
    latencyInfoEl.textContent = `${v.latency.total_ms.toFixed(1)} ms`;
  }

  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // ---- Account pairing ----
  const disconnectedEl = document.getElementById("account-disconnected");
  const connectedEl = document.getElementById("account-connected");
  const pairingInput = document.getElementById("pairing-code-input");
  const connectBtn = document.getElementById("connect-btn");
  const disconnectBtn = document.getElementById("disconnect-btn");
  const pairingError = document.getElementById("pairing-error");
  const connectedEmail = document.getElementById("connected-email");

  // Check current auth state
  chrome.runtime.sendMessage({ action: "GET_AUTH_STATE" }, (res) => {
    if (res && res.is_authenticated) {
      disconnectedEl.style.display = "none";
      connectedEl.style.display = "block";
      // Fetch account email via /api/v1/user/me
      chrome.runtime.sendMessage({ action: "GET_ACCOUNT_INFO" }, (info) => {
        if (info && info.email) connectedEmail.textContent = info.email;
      });
    } else {
      disconnectedEl.style.display = "block";
      connectedEl.style.display = "none";
    }
  });

  connectBtn.addEventListener("click", () => {
    const code = pairingInput.value.trim();
    if (code.length !== 6) {
      pairingError.textContent = "Enter the 6-digit code from your portal.";
      pairingError.style.display = "block";
      return;
    }
    pairingError.style.display = "none";
    connectBtn.disabled = true;
    connectBtn.textContent = "Connecting...";
    chrome.runtime.sendMessage({ action: "PAIR_EXTENSION", code }, (res) => {
      connectBtn.disabled = false;
      connectBtn.textContent = "Connect Account";
      if (chrome.runtime.lastError) {
        pairingError.textContent = "Background error: " + chrome.runtime.lastError.message;
        pairingError.style.display = "block";
        return;
      }
      if (res && res.success) {
        disconnectedEl.style.display = "none";
        connectedEl.style.display = "block";
        pairingInput.value = "";
        // Fetch email now that we are authenticated
        chrome.runtime.sendMessage({ action: "GET_ACCOUNT_INFO" }, (info) => {
          if (info && info.email) connectedEmail.textContent = info.email;
        });
      } else {
        pairingError.textContent = (res && res.error) || "Invalid or expired code. Generate a new one in the portal.";
        pairingError.style.display = "block";
      }
    });
  });

  disconnectBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage({ action: "CLEAR_AUTH_TOKEN" }, () => {
      disconnectedEl.style.display = "block";
      connectedEl.style.display = "none";
      connectedEmail.textContent = "";
    });
  });
});
