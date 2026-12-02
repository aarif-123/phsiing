let allReports=[];
document.addEventListener("pg-admin-data",e=>{if(e.detail.page!=="reports")return;const d=e.detail.data||{};allReports=Array.isArray(d)?d:(d.items||[]);render();});
function render(){const tb=document.getElementById("report-rows");const q=(document.getElementById("search").value||"").toLowerCase(),s=document.getElementById("status").value;
const rows=allReports.filter(x=>(!s||x.status===s)&&(!q||[x.domain,x.report_id,x.scan_id].some(v=>String(v||"").toLowerCase().includes(q))));
const counts={PENDING:0,INVESTIGATING:0,OVERTURNED:0,UPHELD:0};allReports.forEach(x=>counts[x.status]=(counts[x.status]||0)+1);
Object.entries(counts).forEach(([k,v])=>{const el=document.getElementById(k.toLowerCase()+"-count");if(el)el.textContent=v});
tb.innerHTML=rows.length?rows.map(x=>`<tr><td>${PGAdmin.escapeHtml(x.submitted_at||"—")}</td><td>${PGAdmin.escapeHtml(x.domain||"—")}</td><td class="mono">${PGAdmin.escapeHtml(x.scan_id||"—")}</td><td>${PGAdmin.badge(x.original_verdict)}</td><td>${PGAdmin.escapeHtml(x.risk_score??"—")}</td><td>${PGAdmin.escapeHtml(x.independent_reporters??"—")}</td><td>${PGAdmin.badge(x.status)}</td><td><a class="link" href="report-detail.html?id=${encodeURIComponent(x.report_id)}">Review →</a></td></tr>`).join(""):`<tr><td colspan="8" class="empty">No reports match these filters.</td></tr>`;
 document.getElementById("report-total").textContent=`${rows.length} reports shown`; }
document.getElementById("apply-filter").addEventListener("click",render);document.getElementById("search").addEventListener("input",render);
