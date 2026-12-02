/**
 * PhishGuard AI - Content Script (Manifest V3)
 * Implements 150ms Pre-Click Hover Prefetch, <50ms Optimistic Password Lock,
 * and Closed Shadow-DOM Red Forensic Blocking Overlay.
 */

(function () {
  const currentUrl = window.location.href;
  let isPageBlocked = false;
  let isPageUnverified = false;

  // ============================================================================
  // MESSAGE QUEUE – sends chrome.runtime.sendMessage one-at-a-time (sequential)
  // Prevents "Extension context invalidated" errors from overlapping calls
  // ============================================================================
  const messageQueue = [];           // pending {msg, callback}
  let isProcessingQueue = false;     // true while a message is in flight

  function enqueueMessage(msg, callback) {
    messageQueue.push({ msg, callback });
    if (!isProcessingQueue) {
      processQueue();
    }
  }

  function processQueue() {
    if (isProcessingQueue) return;   // already sending one
    const next = messageQueue.shift();
    if (!next) {                     // queue empty
      isProcessingQueue = false;
      return;
    }
    isProcessingQueue = true;

    const { msg, callback } = next;

    try {
      chrome.runtime.sendMessage(msg, (response) => {
        // Mark this message done so the next can go
        isProcessingQueue = false;

        if (chrome.runtime.lastError) {
          console.debug("[PhishGuard] Queue: lastError for action:", msg.action, chrome.runtime.lastError.message);
          if (callback) callback(null, chrome.runtime.lastError);
        } else {
          if (callback) callback(response, null);
        }

        // Process the next queued message immediately
        processQueue();
      });
    } catch (e) {
      isProcessingQueue = false;
      console.debug("[PhishGuard] Queue: extension context invalidated for action:", msg.action, e.message);
      if (callback) callback(null, e);
      processQueue();
    }
  }

  // 1. Initial Page Scan Request (queued)
  if (currentUrl.startsWith("http://") || currentUrl.startsWith("https://")) {
    enqueueMessage({ action: "CHECK_PAGE", url: currentUrl }, (response) => {
      if (response && response.verdict) {
        const v = response.verdict;
        if (v.verdict === "PHISHING") {
          renderClosedShadowBlock(v);
        } else if (v.verdict === "UNKNOWN") {
          renderUnknownState(v);
        }
      }
    });
  }

  // 2. Optimistic Password-Field Locking (<50ms)
  // Prevents credential auto-fill and instant keystroke harvesting on suspicious domains
  function lockPasswordFields() {
    if (isPageBlocked) return;
    const passwordInputs = document.querySelectorAll("input[type='password']");
    passwordInputs.forEach((input) => {
      if (!input.dataset.phishguardLocked) {
        input.dataset.phishguardLocked = "true";
        input.dataset.originalPlaceholder = input.placeholder || "";
        input.placeholder = "🔒 PhishGuard Verifying Page Safety...";
        input.style.filter = "blur(3px)";
        input.style.transition = "filter 0.2s ease";
        input.disabled = true;

        // Query verification (queued)
        enqueueMessage({ action: "CHECK_PAGE", url: currentUrl }, (res) => {
          if (res && res.verdict) {
            if (res.verdict.verdict === "PHISHING") {
              renderClosedShadowBlock(res.verdict);
            } else if (res.verdict.verdict === "UNKNOWN") {
              // Keep locked, show unverified state; never unlock as safe
              input.disabled = true;
              input.placeholder = "\u26A0 PhishGuard Could Not Verify This Page";
            } else {
              // Unlock smoothly for SAFE / SUSPICIOUS
              input.disabled = false;
              input.style.filter = "none";
              input.placeholder = input.dataset.originalPlaceholder;
            }
          } else {
            // Backend unavailable -> unverified, keep locked
            input.disabled = true;
            input.placeholder = "\u26A0 PhishGuard Could Not Verify This Page";
          }
        });
      }
    });
  }

  // Observe DOM additions for dynamically rendered login modal password fields
  const observer = new MutationObserver(() => {
    lockPasswordFields();
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener("DOMContentLoaded", lockPasswordFields);

  // 3. 150ms Pre-Click Hover Prefetch Engine (queued)
  let hoverTimer = null;
  document.addEventListener("mouseover", (event) => {
    const targetAnchor = event.target.closest("a");
    if (!targetAnchor || !targetAnchor.href) return;

    const href = targetAnchor.href;
    if (href.startsWith("http://") || href.startsWith("https://")) {
      hoverTimer = setTimeout(() => {
        enqueueMessage({ action: "PREFETCH_URL", url: href }, null);
      }, 150);
    }
  });

  document.addEventListener("mouseout", (event) => {
    if (hoverTimer) {
      clearTimeout(hoverTimer);
      hoverTimer = null;
    }
  });

  // 4. Closed Shadow-DOM Red Forensic Blocking Overlay
  function renderClosedShadowBlock(verdict) {
    if (isPageBlocked) return;
    isPageBlocked = true;

    // Disconnect DOM observer and stop page scripts
    observer.disconnect();
    window.stop();

    // Create host element
    const hostEl = document.createElement("div");
    hostEl.id = "phishguard-block-root";
    hostEl.style.position = "fixed";
    hostEl.style.top = "0";
    hostEl.style.left = "0";
    hostEl.style.width = "100vw";
    hostEl.style.height = "100vh";
    hostEl.style.zIndex = "2147483647";
    document.documentElement.appendChild(hostEl);

    // Attach Closed Shadow DOM to prevent malicious script tampering
    const shadowRoot = hostEl.attachShadow({ mode: "closed" });

    const reasonsHtml = (verdict.evidence.reasons || [])
      .map((r) => `<li>• ${escapeHtml(r)}</li>`)
      .join("");

    const brandBadge = verdict.evidence.brand_impersonated
      ? `<div class="badge-impersonation">⚠️ Impersonating: <strong>${escapeHtml(verdict.evidence.brand_impersonated)}</strong></div>`
      : "";

    shadowRoot.innerHTML = `
      <style>
        :host {
          all: initial;
        }
        .block-container {
          position: fixed;
          top: 0;
          left: 0;
          width: 100vw;
          height: 100vh;
          background: linear-gradient(135deg, #1A202C 0%, #2D3748 100%);
          color: #FFFFFF;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
          box-sizing: border-box;
        }
        .card {
          background: #111827;
          border: 2px solid #EF4444;
          border-radius: 16px;
          max-width: 680px;
          width: 100%;
          padding: 36px;
          box-shadow: 0 25px 50px -12px rgba(239, 68, 68, 0.25);
        }
        .header {
          display: flex;
          align-items: center;
          gap: 16px;
          margin-bottom: 20px;
        }
        .shield-icon {
          width: 52px;
          height: 52px;
          background: #7F1D1D;
          color: #EF4444;
          border-radius: 12px;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 28px;
        }
        h1 {
          font-size: 24px;
          font-weight: 700;
          color: #F87171;
          margin: 0;
        }
        .subtitle {
          color: #9CA3AF;
          font-size: 14px;
          margin-top: 4px;
        }
        .badge-impersonation {
          background: #991B1B;
          color: #FEE2E2;
          display: inline-block;
          padding: 6px 12px;
          border-radius: 8px;
          font-size: 13px;
          margin: 12px 0;
        }
        .forensic-box {
          background: #1F2937;
          border-radius: 10px;
          padding: 16px;
          margin: 20px 0;
          border-left: 4px solid #EF4444;
        }
        .forensic-title {
          font-size: 12px;
          text-transform: uppercase;
          letter-spacing: 0.05em;
          color: #9CA3AF;
          margin-bottom: 8px;
          font-weight: 600;
        }
        ul {
          list-style: none;
          padding: 0;
          margin: 0;
          font-size: 13.5px;
          color: #E5E7EB;
          line-height: 1.6;
        }
        .meta-bar {
          display: flex;
          justify-content: space-between;
          font-size: 12px;
          color: #6B7280;
          border-top: 1px solid #374151;
          padding-top: 16px;
          margin-top: 24px;
        }
        .btn-return {
          background: #EF4444;
          color: #FFFFFF;
          border: none;
          padding: 12px 24px;
          border-radius: 8px;
          font-weight: 600;
          cursor: pointer;
          font-size: 14px;
          transition: background 0.15s;
        }
        .btn-return:hover {
          background: #DC2626;
        }
      </style>
      <div class="block-container">
        <div class="card">
          <div class="header">
            <div class="shield-icon">🛡️</div>
            <div>
              <h1>Phishing Portal Quarantined</h1>
              <div class="subtitle">Protected by PhishGuard AI (SIH25159 - AICTE System)</div>
            </div>
          </div>
          ${brandBadge}
          <p style="color: #D1D5DB; font-size: 14.5px; line-height: 1.5;">
            PhishGuard AI intercepted this site because it exhibits conclusive hallmarks of credential theft,
            unauthorized brand impersonation, or malicious infrastructure linkage.
          </p>
          <div class="forensic-box">
            <div class="forensic-title">Forensic Threat Evidence</div>
            <ul>${reasonsHtml}</ul>
          </div>
          <div style="display: flex; justify-content: flex-end;">
            <button class="btn-return" id="btn-back">Return to Safety</button>
          </div>
          <div class="meta-bar">
            <span>Risk Score: ${(verdict.risk_score * 100).toFixed(1)}%</span>
            <span>Scan ID: ${escapeHtml(verdict.scan_id)}</span>
            <span>Layer: ${escapeHtml(verdict.layer_reached)}</span>
          </div>
        </div>
      </div>
    `;

    shadowRoot.getElementById("btn-back").addEventListener("click", () => {
      window.history.back();
    });
  }

  // 5. Unknown/Unverified State Banner (backend unavailable or no trustworthy verdict)
  function renderUnknownState(verdict) {
    if (isPageBlocked || isPageUnverified) return;
    isPageUnverified = true;

    const hostEl = document.createElement("div");
    hostEl.id = "phishguard-unknown-root";
    hostEl.style.position = "fixed";
    hostEl.style.top = "0";
    hostEl.style.left = "0";
    hostEl.style.width = "100vw";
    hostEl.style.height = "60px";
    hostEl.style.zIndex = "2147483647";
    hostEl.style.background = "#f59e0b";
    hostEl.style.color = "#ffffff";
    hostEl.style.display = "flex";
    hostEl.style.alignItems = "center";
    hostEl.style.justifyContent = "center";
    hostEl.style.fontFamily = "system-ui, -apple-system, sans-serif";
    hostEl.style.fontSize = "14px";
    hostEl.style.padding = "8px";
    hostEl.style.boxSizing = "border-box";

    hostEl.innerHTML =
      "<strong>\u26A0 PhishGuard Could Not Verify This Page</strong> " +
      "(Scan ID: " + escapeHtml(verdict.scan_id || "unknown") + "). " +
      "Proceed with caution.";

    document.documentElement.appendChild(hostEl);

    // Auto-dismiss after 10 seconds
    setTimeout(() => {
      if (hostEl.parentNode) {
        hostEl.parentNode.removeChild(hostEl);
        isPageUnverified = false;
      }
    }, 10000);
  }

  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // Listen for push messages from background service worker
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.action === "RENDER_BLOCK_SCREEN" && msg.verdict) {
      renderClosedShadowBlock(msg.verdict);
    }
    if (msg.action === "RENDER_UNKNOWN_STATE") {
      renderUnknownState(msg);
    }
  });
})();
