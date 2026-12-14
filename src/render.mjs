import fs from "node:fs";
import path from "node:path";
import { escapeHtml } from "./security.mjs";

export function renderSite(digest, distDir = path.resolve("dist")) {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  fs.copyFileSync(path.resolve("public/_headers"), path.join(distDir, "_headers"));
  fs.copyFileSync(path.resolve("src/scoring.mjs"), path.join(distDir, "scoring.mjs"));
  fs.writeFileSync(path.join(distDir, "digest.json"), JSON.stringify(digest, null, 2), "utf8");

  const stylesCss = `:root {
  --bg: #09090b;
  --surface: #121216;
  --surface-hover: #1a1a20;
  --border: #27272a;
  --border-strong: #3f3f46;
  --text: #fafafa;
  --text-muted: #a1a1aa;
  --primary: #3b82f6;
  --primary-soft: rgba(59, 130, 246, 0.14);
  --crit: #ef4444;
  --crit-bg: rgba(239, 68, 68, 0.12);
  --crit-border: rgba(239, 68, 68, 0.35);
  --high: #f59e0b;
  --high-bg: rgba(245, 158, 11, 0.12);
  --high-border: rgba(245, 158, 11, 0.35);
  --elev: #38bdf8;
  --elev-bg: rgba(56, 189, 248, 0.12);
  --elev-border: rgba(56, 189, 248, 0.35);
  --ok: #10b981;
  --ok-bg: rgba(16, 185, 129, 0.11);
  --ok-border: rgba(16, 185, 129, 0.3);
  --ok-text: #a7f3d0;
  --radius: 12px;
  --shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
}

[data-theme="light"] {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-hover: #f1f5f9;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-muted: #475569;
  --primary: #2563eb;
  --primary-soft: rgba(37, 99, 235, 0.1);
  --crit: #dc2626;
  --crit-bg: #fef2f2;
  --crit-border: #fecaca;
  --high: #d97706;
  --high-bg: #fffbeb;
  --high-border: #fde68a;
  --elev: #0284c7;
  --elev-bg: #f0f9ff;
  --elev-border: #bae6fd;
  --ok: #059669;
  --ok-bg: #ecfdf5;
  --ok-border: #a7f3d0;
  --ok-text: #065f46;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}

/* Navbar */
.navbar {
  position: sticky;
  top: 0;
  z-index: 30;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
.nav-inner {
  max-width: 1100px;
  margin: 0 auto;
  padding: 13px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 1.05rem;
  letter-spacing: -0.02em;
}
.live-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--ok);
  box-shadow: 0 0 0 4px var(--ok-bg);
}
.nav-inner{flex-wrap:wrap}.suite-nav{display:flex;align-items:center;gap:4px;background:var(--surface-hover,#f1f5f9);border:1px solid var(--border,#e2e8f0);padding:3px;border-radius:999px}.suite-link{text-decoration:none;color:var(--text-muted,#475569);font-size:.82rem;font-weight:600;padding:5px 12px;border-radius:999px;transition:background .15s,color .15s}.suite-link:hover{color:var(--text,#0f172a)}.suite-link.active{background:var(--surface,#fff);color:var(--primary,#2563eb);box-shadow:0 1px 2px rgba(15,23,42,.08)}
.nav-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
.sync-label {
  font-size: 0.78rem;
  color: var(--text-muted);
}

/* Container */
.container {
  max-width: 1100px;
  margin: 0 auto;
  padding: 28px 20px 80px;
}

/* Hero */
.hero { margin-bottom: 20px; }
.hero h1 {
  margin: 0 0 6px;
  font-size: 1.65rem;
  font-weight: 800;
  letter-spacing: -0.025em;
}
.hero p {
  margin: 0;
  color: var(--text-muted);
  font-size: 0.95rem;
  max-width: 720px;
}

/* Buttons & Inputs */
button {
  font-family: inherit;
  cursor: pointer;
  border-radius: 8px;
  font-weight: 600;
  font-size: 0.85rem;
  transition: all 0.15s ease;
}
.btn-primary {
  background: var(--primary);
  color: #ffffff;
  border: 1px solid var(--primary);
  padding: 8px 14px;
}
.btn-primary:hover { filter: brightness(1.08); }

.btn-ghost {
  background: transparent;
  color: var(--text-muted);
  border: 1px solid var(--border);
  padding: 7px 12px;
}
.btn-ghost:hover {
  background: var(--surface-hover);
  color: var(--text);
  border-color: var(--border-strong);
}

input[type="text"], input[type="search"], input[type="email"], select {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  padding: 9px 12px;
  font-size: 0.88rem;
  font-family: inherit;
  outline: none;
}
input:focus, select:focus { border-color: var(--primary); }

/* Quick Guide */
details.guide {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 16px;
  margin-bottom: 20px;
  box-shadow: var(--shadow);
}
details.guide summary {
  cursor: pointer;
  font-weight: 600;
  font-size: 0.88rem;
  list-style: none;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
details.guide summary::-webkit-details-marker { display: none; }
.guide-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 14px;
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}
.guide-item h3 { margin: 0 0 4px; font-size: 0.86rem; }
.guide-item p { margin: 0; font-size: 0.82rem; color: var(--text-muted); }

/* Tech Stack Selector */
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  margin-bottom: 20px;
  box-shadow: var(--shadow);
}
.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 10px;
}
.panel-title {
  font-size: 0.94rem;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 8px;
}
.count-chip {
  background: var(--surface-hover);
  border: 1px solid var(--border);
  color: var(--text-muted);
  font-size: 0.74rem;
  padding: 2px 9px;
  border-radius: 999px;
}
.pill-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
  margin-bottom: 14px;
}
.pill-btn {
  background: var(--bg);
  color: var(--text-muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 5px 13px;
  font-size: 0.82rem;
  font-weight: 500;
}
.pill-btn:hover { border-color: var(--border-strong); color: var(--text); }
.pill-btn.active {
  background: var(--primary);
  color: #ffffff;
  border-color: var(--primary);
}
.add-tool-row { display: flex; gap: 8px; max-width: 420px; }
.add-tool-row input { flex: 1; }

/* Clickable KPI Grid */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 12px;
  margin-bottom: 22px;
}
.kpi-btn {
  text-align: left;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 18px;
  box-shadow: var(--shadow);
  color: var(--text);
}
.kpi-btn:hover { border-color: var(--border-strong); background: var(--surface-hover); }
.kpi-btn.active { border-color: var(--primary); box-shadow: 0 0 0 1px var(--primary); }
.kpi-label { font-size: 0.82rem; font-weight: 600; color: var(--text); }
.kpi-hint { font-size: 0.75rem; color: var(--text-muted); margin: 2px 0 8px; font-weight: 400; }
.kpi-value { font-size: 1.85rem; font-weight: 800; letter-spacing: -0.03em; }
.kpi-value.crit { color: var(--crit); }
.kpi-value.high { color: var(--high); }
.kpi-value.elev { color: var(--elev); }

/* Toolbar */
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.tabs {
  display: inline-flex;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 3px;
}
.tab-btn {
  background: transparent;
  color: var(--text-muted);
  border: none;
  padding: 7px 14px;
  border-radius: 6px;
  font-size: 0.85rem;
}
.tab-btn.active { background: var(--surface-hover); color: var(--text); }
.toolbar-right {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  flex: 1;
  justify-content: flex-end;
  min-width: 260px;
}
.toolbar-right input[type="search"] { flex: 1; max-width: 340px; min-width: 180px; }

/* Vulnerability Cards */
.card-list { display: flex; flex-direction: column; gap: 14px; }
.vuln-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--elev);
  border-radius: var(--radius);
  padding: 20px 22px;
  box-shadow: var(--shadow);
}
.vuln-card.sev-critical { border-left-color: var(--crit); }
.vuln-card.sev-high { border-left-color: var(--high); }

.vuln-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}
.badge-group { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }

.sev-pill {
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  padding: 3px 10px;
  border-radius: 999px;
}
.sev-pill.critical { background: var(--crit-bg); color: var(--crit); border: 1px solid var(--crit-border); }
.sev-pill.high { background: var(--high-bg); color: var(--high); border: 1px solid var(--high-border); }
.sev-pill.elevated { background: var(--elev-bg); color: var(--elev); border: 1px solid var(--elev-border); }

.badge {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-hover);
  color: var(--text-muted);
}
.badge.tool { background: var(--primary-soft); border-color: rgba(59,130,246,0.35); color: var(--primary); }
.badge.ransom { background: var(--crit-bg); border-color: var(--crit-border); color: var(--crit); }

.due-badge { font-size: 0.78rem; color: var(--text-muted); }
.due-badge strong { color: var(--text); }

.vuln-title { margin: 0 0 6px; font-size: 1.12rem; font-weight: 700; letter-spacing: -0.01em; }
.vuln-desc { margin: 0 0 14px; font-size: 0.92rem; color: var(--text-muted); }

.signal-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
  font-size: 0.82rem;
  color: var(--text-muted);
}
.signal-tag {
  font-weight: 600;
  color: var(--text);
}

.fix-box {
  background: var(--ok-bg);
  border: 1px solid var(--ok-border);
  border-radius: 9px;
  padding: 12px 14px;
  font-size: 0.88rem;
  color: var(--ok-text);
  margin-bottom: 14px;
}
.fix-box strong { color: var(--ok); }

.vuln-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  font-size: 0.79rem;
  color: var(--text-muted);
}
.cve-link {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--primary);
  text-decoration: none;
  font-weight: 600;
}
.cve-link:hover { text-decoration: underline; }

/* News Cards */
.news-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  box-shadow: var(--shadow);
}
.news-card a {
  color: var(--text);
  text-decoration: none;
  font-weight: 700;
  font-size: 1rem;
  display: inline-block;
  margin-top: 6px;
}
.news-card a:hover { color: var(--primary); }
.news-summary { margin: 6px 0 0; font-size: 0.88rem; color: var(--text-muted); }

.empty-state {
  text-align: center;
  padding: 48px 20px;
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: var(--radius);
  color: var(--text-muted);
}

/* Modal */
dialog.modal {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  padding: 24px;
  max-width: 440px;
  width: calc(100% - 32px);
}
dialog.modal::backdrop { background: rgba(0, 0, 0, 0.7); backdrop-filter: blur(4px); }
.modal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
.modal-head h2 { margin: 0; font-size: 1.15rem; }
.modal-form { display: flex; flex-direction: column; gap: 12px; margin-top: 14px; }
.modal-form label { font-size: 0.82rem; color: var(--text-muted); display: flex; flex-direction: column; gap: 6px; }
.status-msg { font-size: 0.84rem; min-height: 20px; color: var(--ok); }
.status-msg.err { color: var(--crit); }

.toast {
  position: fixed;
  bottom: 20px;
  right: 20px;
  background: var(--text);
  color: var(--bg);
  padding: 10px 16px;
  border-radius: 8px;
  font-size: 0.84rem;
  font-weight: 600;
  opacity: 0;
  pointer-events: none;
  transform: translateY(8px);
  transition: opacity 0.2s ease, transform 0.2s ease;
}
.toast.show { opacity: 1; transform: translateY(0); }
.hidden { display: none; }
`;

  const appJs = `import { scoreVulnerability } from "./scoring.mjs";

const STORAGE_KEY = "threat_digest_selected_stack_v5";
const CUSTOM_PILLS_KEY = "threat_digest_custom_pills_v5";
const THEME_KEY = "threat_digest_theme_v5";

let digestData = null;
let selectedTools = new Set();
let allPills = [];
let severityFilter = "all"; // all | critical | high | ransomware

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
}

function matchesAny(text, tools) {
  if (!tools.length) return [];
  const hits = [];
  for (const t of tools) {
    const escaped = t.replace(/[.*+?^\${}()|[\\]\\\\]/g, "\\\\$&");
    if (new RegExp("\\\\b" + escaped + "\\\\b", "i").test(text)) {
      hits.push(t);
    }
  }
  return hits;
}

function saveState() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify([...selectedTools]));
  const customOnly = allPills.filter((p) => !digestData.defaultPills.includes(p));
  localStorage.setItem(CUSTOM_PILLS_KEY, JSON.stringify(customOnly));
}

function formatEpssSignal(v) {
  const pct = Number(v.epss || 0) * 100;
  const rank = Math.round(Number(v.percentile || 0) * 100);
  if (pct < 1) {
    return "Confirmed Active Exploit (EPSS score still calibrating)";
  }
  return \`Exploit Likelihood: \${pct.toFixed(1)}% in 30 days (\${rank}th percentile)\`;
}

function renderPills() {
  const bar = document.getElementById("stackBar");
  const countEl = document.getElementById("selectedCount");
  countEl.textContent = selectedTools.size ? selectedTools.size + " selected" : "Showing all";

  bar.innerHTML = allPills.map((tool) => {
    const active = selectedTools.has(tool) ? " active" : "";
    return \`<button type="button" class="pill-btn\${active}" data-tool="\${esc(tool)}">\${esc(tool)}</button>\`;
  }).join("");

  bar.querySelectorAll(".pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tool = btn.getAttribute("data-tool");
      if (selectedTools.has(tool)) selectedTools.delete(tool);
      else selectedTools.add(tool);
      saveState();
      renderPills();
      renderDashboard();
    });
  });
}

function renderDashboard() {
  if (!digestData) return;
  const activeList = [...selectedTools];
  const query = document.getElementById("searchInput").value.trim().toLowerCase();
  const sortBy = document.getElementById("sortSelect").value;

  const baseVulns = digestData.vulnerabilities
    .map((v) => {
      const blob = v.cve + " " + v.vendorProject + " " + v.product + " " + v.vulnerabilityName + " " + v.shortDescription;
      const hits = matchesAny(blob, activeList);
      const score = scoreVulnerability(v);
      return { ...v, hits, score, blobLower: blob.toLowerCase() };
    })
    .filter((v) => {
      if (activeList.length > 0 && v.hits.length === 0) return false;
      if (query && !v.blobLower.includes(query)) return false;
      return true;
    });

  // Update KPI counts before applying KPI filter
  const critCount = baseVulns.filter((v) => v.score.level === "critical").length;
  const highCount = baseVulns.filter((v) => v.score.level === "high").length;
  const elevCount = baseVulns.filter((v) => v.score.level === "elevated").length;
  const ransomCount = baseVulns.filter((v) => v.knownRansomwareCampaignUse === "Known").length;

  document.getElementById("kpiAll").textContent = baseVulns.length;
  document.getElementById("kpiCrit").textContent = critCount;
  document.getElementById("kpiHigh").textContent = highCount;
  document.getElementById("kpiElev").textContent = elevCount;
  document.getElementById("kpiRansom").textContent = ransomCount;

  // Apply clickable KPI filter
  let filteredVulns = baseVulns.filter((v) => {
    if (severityFilter === "critical") return v.score.level === "critical";
    if (severityFilter === "high") return v.score.level === "high";
    if (severityFilter === "elevated") return v.score.level === "elevated";
    if (severityFilter === "ransomware") return v.knownRansomwareCampaignUse === "Known";
    return true;
  });

  if (sortBy === "newest") {
    filteredVulns.sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)));
  } else if (sortBy === "due") {
    filteredVulns.sort((a, b) => String(a.dueDate).localeCompare(String(b.dueDate)));
  } else {
    filteredVulns.sort((a, b) =>
      b.score.tier - a.score.tier ||
      String(b.dateAdded).localeCompare(String(a.dateAdded)) ||
      b.percentile - a.percentile
    );
  }

  const newsSource = document.getElementById("newsSourceSelect").value;
  const newsSort = document.getElementById("newsSortSelect").value;

  const filteredNews = digestData.news
    .map((n) => {
      const blob = n.title + " " + n.summary + " " + n.source;
      const hits = matchesAny(blob, activeList);
      const pubMs = Date.parse(n.pubDate || "") || 0;
      return { ...n, hits, pubMs, blobLower: blob.toLowerCase() };
    })
    .filter((n) => {
      if (newsSource !== "all" && n.source !== newsSource) return false;
      if (activeList.length > 0 && n.hits.length === 0) return false;
      if (query && !n.blobLower.includes(query)) return false;
      return true;
    })
    .sort((a, b) => {
      if (newsSort === "matches") return b.hits.length - a.hits.length || b.pubMs - a.pubMs;
      return b.pubMs - a.pubMs;
    });

  document.getElementById("tabVulnsCount").textContent = filteredVulns.length;
  document.getElementById("tabNewsCount").textContent = filteredNews.length;

  // Highlight active KPI card
  document.querySelectorAll(".kpi-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-filter") === severityFilter);
  });

  const vulnEl = document.getElementById("vulnList");
  if (!filteredVulns.length) {
    vulnEl.innerHTML = '<div class="empty-state">No active threats match this filter. Click <strong>All Active Threats</strong> or <strong>Show All</strong> to reset.</div>';
  } else {
    vulnEl.innerHTML = filteredVulns.map((v) => {
      const toolsHtml = v.hits.map((t) => '<span class="badge tool">' + esc(t) + '</span>').join("");
      const ransomHtml = v.knownRansomwareCampaignUse === "Known" ? '<span class="badge ransom">Ransomware</span>' : "";
      return \`<article class="vuln-card sev-\${v.score.level}">
        <div class="vuln-header">
          <div class="badge-group">
            <span class="sev-pill \${v.score.level}">\${esc(v.score.label)}</span>
            \${ransomHtml}
            \${toolsHtml}
          </div>
          <div class="due-badge">Fix Recommended By: <strong>\${esc(v.dueDate)}</strong></div>
        </div>

        <h3 class="vuln-title">\${(v.vendorProject || "").toLowerCase() === (v.product || "").toLowerCase() ? esc(v.vendorProject) : esc(v.vendorProject) + " — " + esc(v.product)}</h3>
        <p class="vuln-desc">\${esc(v.shortDescription)}</p>

        <div class="signal-row">
          <span class="signal-tag">Why it's flagged: \${esc(v.score.reason)}</span>
          <span>•</span>
          <span>\${esc(formatEpssSignal(v))}</span>
        </div>

        <div class="fix-box">
          <strong>How to fix it:</strong> \${esc(v.requiredAction)}
        </div>

        <div class="vuln-footer">
          <a class="cve-link" href="https://www.cve.org/CVERecord?id=\${encodeURIComponent(v.cve)}" target="_blank" rel="noopener noreferrer">Official Record: \${esc(v.cve)} ↗</a>
          <span>Added to CISA KEV: \${esc(v.dateAdded)}</span>
        </div>
      </article>\`;
    }).join("");
  }

  const newsEl = document.getElementById("newsList");
  if (!filteredNews.length) {
    newsEl.innerHTML = '<div class="empty-state">No recent security news matches your selected tools.</div>';
  } else {
    newsEl.innerHTML = filteredNews.map((n) => {
      const tags = n.hits.map((t) => '<span class="badge tool">' + esc(t) + '</span>').join("");
      return \`<article class="news-card">
        <div class="badge-group">
          <span class="badge">\${esc(n.source)}</span>
          \${tags}
        </div>
        <a href="\${esc(n.link)}" target="_blank" rel="noopener noreferrer">\${esc(n.title)} ↗</a>
        <p class="news-summary">\${esc(n.summary)}</p>
      </article>\`;
    }).join("");
  }
}

async function init() {
  // Restore theme
  const savedTheme = localStorage.getItem(THEME_KEY) || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  const themeBtn = document.getElementById("themeToggleBtn");
  themeBtn.textContent = savedTheme === "light" ? "Dark Mode" : "Light Mode";
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem(THEME_KEY, next);
    themeBtn.textContent = next === "light" ? "Dark Mode" : "Light Mode";
  });

  const resp = await fetch("./digest.json");
  digestData = await resp.json();

  const savedCustom = JSON.parse(localStorage.getItem(CUSTOM_PILLS_KEY) || "[]");
  allPills = [...new Set([...digestData.defaultPills, ...savedCustom])];
  const savedSelected = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
  selectedTools = new Set(savedSelected);

  document.getElementById("searchInput").addEventListener("input", renderDashboard);
  document.getElementById("sortSelect").addEventListener("change", renderDashboard);

  document.querySelectorAll(".kpi-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      severityFilter = btn.getAttribute("data-filter");
      renderDashboard();
    });
  });

  document.getElementById("clearStackBtn").addEventListener("click", () => {
    selectedTools.clear();
    severityFilter = "all";
    document.getElementById("newsSourceSelect").value = "all";
    saveState();
    renderPills();
    renderDashboard();
    showToast("Reset all filters");
  });

  document.getElementById("addCustomForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = document.getElementById("customToolInput");
    const val = input.value.trim();
    if (val.length >= 2 && val.length <= 40) {
      if (!allPills.includes(val)) allPills.push(val);
      selectedTools.add(val);
      input.value = "";
      saveState();
      renderPills();
      renderDashboard();
      showToast("Added " + val + " to your stack");
    }
  });

  const sourceSelect = document.getElementById("newsSourceSelect");
  const newsSortSelect = document.getElementById("newsSortSelect");
  const vulnSortSelect = document.getElementById("sortSelect");
  const searchInput = document.getElementById("searchInput");

  const sources = [...new Set(digestData.news.map((n) => n.source).filter(Boolean))].sort();
  sources.forEach((src) => {
    const opt = document.createElement("option");
    opt.value = src;
    opt.textContent = "Source: " + src;
    sourceSelect.appendChild(opt);
  });

  sourceSelect.addEventListener("change", renderDashboard);
  newsSortSelect.addEventListener("change", renderDashboard);

  const tabVulns = document.getElementById("tabVulns");
  const tabNews = document.getElementById("tabNews");
  const vulnList = document.getElementById("vulnList");
  const newsList = document.getElementById("newsList");

  function switchTab(tab) {
    const isNews = tab === "news";
    tabNews.classList.toggle("active", isNews);
    tabVulns.classList.toggle("active", !isNews);
    newsList.classList.toggle("hidden", !isNews);
    vulnList.classList.toggle("hidden", isNews);
    sourceSelect.classList.toggle("hidden", !isNews);
    newsSortSelect.classList.toggle("hidden", !isNews);
    vulnSortSelect.classList.toggle("hidden", isNews);
    searchInput.placeholder = isNews
      ? "Search news headlines, summaries, or sources..."
      : "Search by product, vendor, or CVE...";
  }

  tabVulns.addEventListener("click", () => switchTab("vulns"));
  tabNews.addEventListener("click", () => switchTab("news"));

  document.querySelectorAll(".kpi-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab("vulns"));
  });

  const modal = document.getElementById("alertModal");
  document.getElementById("openAlertsBtn").addEventListener("click", () => {
    const summary = document.getElementById("modalStackSummary");
    summary.textContent = selectedTools.size
      ? "Monitoring: " + [...selectedTools].join(", ")
      : "Monitoring: All active threats (select tools first to narrow)";
    modal.showModal();
  });
  document.getElementById("closeAlertsBtn").addEventListener("click", () => modal.close());

  document.getElementById("alertForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const statusEl = document.getElementById("alertStatus");
    const email = document.getElementById("alertEmail").value.trim();
    const frequency = document.getElementById("alertFreq").value;
    statusEl.className = "status-msg";
    statusEl.textContent = "Saving preferences...";

    try {
      const res = await fetch("/api/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, frequency, stack: [...selectedTools] })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not save subscription.");
      statusEl.textContent = data.message || "Subscribed!";
      showToast("Email alert preferences saved");
    } catch (err) {
      statusEl.className = "status-msg err";
      statusEl.textContent = err.message;
    }
  });

  renderPills();
  renderDashboard();
}

init();
`;

  const syncDate = digest.generatedAt.slice(0, 10);
  const indexHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ThreatDigest — Active Security Threats, Simplified</title>
  <link rel="stylesheet" href="./styles.css" />
</head>
<body>
  <nav class="navbar">
    <div class="nav-inner">
      <div class="brand">
        <span class="live-dot"></span>
        <span>ThreatDigest</span>
      </div>
      <nav class="suite-nav" aria-label="Security Suite">
        <a href="https://stack-threat-digest.pages.dev" class="suite-link active">ThreatDigest</a>
        <a href="https://url-threat-brief.pages.dev" class="suite-link">ThreatBrief</a>
        <a href="https://agent-gate-d7o.pages.dev" class="suite-link">AgentGate</a>
      </nav>
      <div class="nav-actions">
        <span class="sync-label">Synced ${escapeHtml(syncDate)}</span>
        <button id="themeToggleBtn" type="button" class="btn-ghost">Light Mode</button>
        <button id="openAlertsBtn" type="button" class="btn-primary">Email Alerts</button>
      </div>
    </div>
  </nav>

  <main class="container">
    <header class="hero">
      <h1>Active Security Threats, Simplified</h1>
      <p>Every item below is a confirmed software flaw being actively exploited by attackers right now. Click the tools you use to filter out noise and see exactly what to update first.</p>
    </header>

    <details class="guide">
      <summary>
        <span>New here? How to read this dashboard in 15 seconds</span>
        <span>▾</span>
      </summary>
      <div class="guide-grid">
        <div class="guide-item">
          <h3>1. Pick Your Tools</h3>
          <p>Click the software you use (like Windows, Chrome, or Cisco). Everything updates instantly to show only threats that impact you.</p>
        </div>
        <div class="guide-item">
          <h3>2. Start With Red Cards</h3>
          <p><strong>CRITICAL — ACT NOW</strong> flags ransomware threats, emergency deadlines, and brand-new high-impact zero-days.</p>
        </div>
        <div class="guide-item">
          <h3>3. Follow the Green Box</h3>
          <p>Each card gives you a plain-English <strong>How to fix it</strong> action and a recommended deadline.</p>
        </div>
      </div>
    </details>

    <section class="panel">
      <div class="panel-header">
        <div class="panel-title">
          <span>Your Tech Stack</span>
          <span id="selectedCount" class="count-chip">Showing all</span>
        </div>
        <button id="clearStackBtn" type="button" class="btn-ghost">Reset Filters</button>
      </div>
      <div id="stackBar" class="pill-grid"></div>
      <form id="addCustomForm" class="add-tool-row">
        <input id="customToolInput" type="text" placeholder="Add another tool (e.g., WordPress, Jenkins, Zoom)..." />
        <button type="submit" class="btn-ghost">+ Add</button>
      </form>
    </section>

    <section class="kpi-grid">
      <button type="button" class="kpi-btn active" data-filter="all">
        <div class="kpi-label">All Active Threats</div>
        <div class="kpi-hint">Confirmed exploited (90d)</div>
        <div id="kpiAll" class="kpi-value">0</div>
      </button>
      <button type="button" class="kpi-btn" data-filter="critical">
        <div class="kpi-label">Critical — Act Now</div>
        <div class="kpi-hint">Zero-days, ransomware, urgent</div>
        <div id="kpiCrit" class="kpi-value crit">0</div>
      </button>
      <button type="button" class="kpi-btn" data-filter="high">
        <div class="kpi-label">High Priority</div>
        <div class="kpi-hint">High-impact or recent flaws</div>
        <div id="kpiHigh" class="kpi-value high">0</div>
      </button>
      <button type="button" class="kpi-btn" data-filter="elevated">
        <div class="kpi-label">Confirmed Exploit</div>
        <div class="kpi-hint">CISA KEV baseline threats</div>
        <div id="kpiElev" class="kpi-value elev">0</div>
      </button>
      <button type="button" class="kpi-btn" data-filter="ransomware">
        <div class="kpi-label">Ransomware Linked</div>
        <div class="kpi-hint">Used in active ransomware</div>
        <div id="kpiRansom" class="kpi-value crit">0</div>
      </button>
    </section>

    <div class="toolbar">
      <div class="tabs">
        <button id="tabVulns" type="button" class="tab-btn active">Active Threats (<span id="tabVulnsCount">0</span>)</button>
        <button id="tabNews" type="button" class="tab-btn">Security News (<span id="tabNewsCount">0</span>)</button>
      </div>
      <div class="toolbar-right">
        <input id="searchInput" type="search" placeholder="Search by product, vendor, or CVE..." />
        <select id="sortSelect" aria-label="Sort threats">
          <option value="priority">Sort: Most Urgent First</option>
          <option value="newest">Sort: Most Recent</option>
          <option value="due">Sort: Soonest Fix Deadline</option>
        </select>
        <select id="newsSourceSelect" class="hidden" aria-label="Filter news by source">
          <option value="all">Source: All Feeds</option>
        </select>
        <select id="newsSortSelect" class="hidden" aria-label="Sort news">
          <option value="newest">Sort: Newest First</option>
          <option value="matches">Sort: Most Stack Matches</option>
        </select>
      </div>
    </div>

    <section id="vulnList" class="card-list"></section>
    <section id="newsList" class="card-list hidden"></section>
  </main>

  <dialog id="alertModal" class="modal">
    <div class="modal-head">
      <h2>Get Email Alerts</h2>
      <button id="closeAlertsBtn" type="button" class="btn-ghost">✕</button>
    </div>
    <p id="modalStackSummary" class="kpi-hint"></p>
    <form id="alertForm" class="modal-form">
      <label>
        Email Address
        <input id="alertEmail" type="email" required placeholder="you@example.com" />
      </label>
      <label>
        Delivery Schedule
        <select id="alertFreq">
          <option value="daily">Daily Morning Digest (7:00 AM CST)</option>
          <option value="weekly">Weekly Summary (Mondays)</option>
        </select>
      </label>
      <button type="submit" class="btn-primary">Save Alert Preferences</button>
      <div id="alertStatus" class="status-msg"></div>
    </form>
  </dialog>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>
  <script type="module" src="./app.js"></script>
</body>
</html>
`;

  fs.writeFileSync(path.join(distDir, "styles.css"), stylesCss, "utf8");
  fs.writeFileSync(path.join(distDir, "app.js"), appJs, "utf8");
  fs.writeFileSync(path.join(distDir, "index.html"), indexHtml, "utf8");
}
