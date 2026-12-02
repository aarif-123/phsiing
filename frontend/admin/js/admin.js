/* Shared admin-page helpers. API responses are never replaced with demo values. */
(() => {
  // Read API base at call time so admin-auth.js can set it before first call
  const getApiBase = () => window.PHISHGUARD_API_BASE || (typeof CONFIG !== "undefined" && CONFIG.API_BASE_URL) || "";
  const $ = (s, root=document) => root.querySelector(s);
  const $$ = (s, root=document) => [...root.querySelectorAll(s)];
  async function api(path, options={}) {
    // Get auth token at call time
    let token = null;
    try {
      if (typeof getAuthToken === "function") {
        token = await getAuthToken();
      }
    } catch (e) { /* not authenticated yet */ }
    const response = await fetch(`${getApiBase()}${path}`, {
      headers:{
        "Content-Type":"application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
        ...(options.headers||{})
      },
      ...options
    });
    if (!response.ok) {
      const body = await response.json().catch(()=>({}));
      throw new Error(body.detail || body.message || `Request failed (${response.status})`);
    }
    return response.status === 204 ? null : response.json();
  }
  function showState(el, message, kind="empty") {
    if (!el) return;
    el.innerHTML = `<tr><td colspan="12" class="empty">${escapeHtml(message)}</td></tr>`;
  }
  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function badge(value) {
    const key=String(value||"UNKNOWN").toLowerCase().replace(/[^a-z]/g,"");
    return `<span class="badge ${key}">${escapeHtml(value||"UNKNOWN")}</span>`;
  }
  function cell(value, cls="") { return `<td class="${cls}">${escapeHtml(value ?? "—")}</td>`; }
  function linkCell(label, href) { return `<td><a class="link" href="${href}">${escapeHtml(label)}</a></td>`; }
  async function loadTable({endpoint, tbody, map, empty="No records found."}) {
    const target=$(tbody); if(!target) return;
    showState(target,"Loading records…");
    try {
      const data=await api(endpoint);
      const rows=Array.isArray(data)?data:(data?.items||data?.results||[]);
      if(!rows.length){showState(target,empty);return;}
      target.innerHTML=rows.map(map).join("");
    } catch(err) { showState(target,`Unable to load records: ${err.message}`); }
  }
  window.PGAdmin={api,$,$$,escapeHtml,badge,cell,linkCell,loadTable,showState};
  // Wait for admin auth to complete before auto-loading page data
  document.addEventListener("pg-admin-ready", () => {
    const page=document.body.dataset.page;
    const endpointMap={
      overview:"/api/v1/admin/overview",
      reports:"/api/v1/admin/reports",
      threats:"/api/v1/admin/threat-feed",
      policies:"/api/v1/admin/policies",
      users:"/api/v1/admin/users",
      health:"/api/v1/health",
      audit:"/api/v1/admin/audit-logs"
    };
    const endpoint=endpointMap[page];
    if(!endpoint) return;
    api(endpoint).then(data=>{
      document.dispatchEvent(new CustomEvent("pg-admin-data",{detail:{page,data}}));
    }).catch(err=>{
      document.dispatchEvent(new CustomEvent("pg-admin-error",{detail:{page,message:err.message}}));
    });
  });
})();
