document.addEventListener("pg-admin-data",e=>{
 if(e.detail.page!=="overview")return; const d=e.detail.data||{};
 const put=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=(v===null||v===undefined||v==="")?"Not available":v};
 put("total-scans",d.total_scans);put("phishing-count",d.phishing_detections);put("open-reports",d.open_reports);put("blocked-events",d.blocked_events);
 const rows=d.recent_detections||[];const tb=document.getElementById("recent-detections");
 tb.innerHTML=rows.length?rows.map(x=>`<tr><td>${PGAdmin.escapeHtml(x.created_at||"—")}</td><td>${PGAdmin.escapeHtml(x.domain||"—")}</td><td>${PGAdmin.badge(x.verdict)}</td><td>${PGAdmin.escapeHtml(x.risk_score??"—")}</td><td>${PGAdmin.escapeHtml(x.prevention_action||"Not recorded")}</td><td class="mono">${PGAdmin.escapeHtml(x.scan_id||"—")}</td></tr>`).join(""):`<tr><td colspan="6" class="empty">No detection records returned.</td></tr>`;
 const reports=d.recent_reports||[];const rt=document.getElementById("recent-reports");
 rt.innerHTML=reports.length?reports.map(x=>`<tr><td>${PGAdmin.escapeHtml(x.submitted_at||"—")}</td><td>${PGAdmin.escapeHtml(x.domain||"—")}</td><td>${PGAdmin.badge(x.original_verdict)}</td><td>${PGAdmin.badge(x.status)}</td><td class="mono">${PGAdmin.escapeHtml(x.report_id||"—")}</td><td><a class="link" href="report-detail.html?id=${encodeURIComponent(x.report_id||"")}">Review</a></td></tr>`).join(""):`<tr><td colspan="6" class="empty">No reports returned.</td></tr>`;
 const chart=document.getElementById("scan-chart"), trend=d.scan_trend||[];
 chart.innerHTML=trend.length?trend.map(x=>`<div class="chart-col"><div class="chart-bar" title="${PGAdmin.escapeHtml(x.count)} scans" style="height:${Math.max(3,Math.min(100,Number(x.count)/Math.max(1,...trend.map(t=>Number(t.count)||0))*100))}%"></div><small>${PGAdmin.escapeHtml(x.label||x.date||"")}</small></div>`).join(""):`<div class="empty">Scan trend data not available.</div>`;
});
document.addEventListener("pg-admin-error",e=>{if(e.detail.page==="overview")document.querySelectorAll(".metric-value").forEach(x=>x.textContent="Unavailable")});
