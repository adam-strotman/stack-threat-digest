import { scoreVulnerability } from "./scoring.mjs";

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
    const escaped = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp("\\b" + escaped + "\\b", "i").test(text)) {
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
  return `Exploit Likelihood: ${pct.toFixed(1)}% in 30 days (${rank}th percentile)`;
}

function renderPills() {
  const bar = document.getElementById("stackBar");
  const countEl = document.getElementById("selectedCount");
  countEl.textContent = selectedTools.size ? selectedTools.size + " selected" : "Showing all";

  bar.innerHTML = allPills.map((tool) => {
    const active = selectedTools.has(tool) ? " active" : "";
    return `<button type="button" class="pill-btn${active}" data-tool="${esc(tool)}">${esc(tool)}</button>`;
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
      return `<article class="vuln-card sev-${v.score.level}">
        <div class="vuln-header">
          <div class="badge-group">
            <span class="sev-pill ${v.score.level}">${esc(v.score.label)}</span>
            ${ransomHtml}
            ${toolsHtml}
          </div>
          <div class="due-badge">Fix Recommended By: <strong>${esc(v.dueDate)}</strong></div>
        </div>

        <h3 class="vuln-title">${(v.vendorProject || "").toLowerCase() === (v.product || "").toLowerCase() ? esc(v.vendorProject) : esc(v.vendorProject) + " — " + esc(v.product)}</h3>
        <p class="vuln-desc">${esc(v.shortDescription)}</p>

        <div class="signal-row">
          <span class="signal-tag">Why it's flagged: ${esc(v.score.reason)}</span>
          <span>•</span>
          <span>${esc(formatEpssSignal(v))}</span>
        </div>

        <div class="fix-box">
          <strong>How to fix it:</strong> ${esc(v.requiredAction)}
        </div>

        <div class="vuln-footer">
          <a class="cve-link" href="https://www.cve.org/CVERecord?id=${encodeURIComponent(v.cve)}" target="_blank" rel="noopener noreferrer">Official Record: ${esc(v.cve)} ↗</a>
          <span>Added to CISA KEV: ${esc(v.dateAdded)}</span>
        </div>
      </article>`;
    }).join("");
  }

  const newsEl = document.getElementById("newsList");
  if (!filteredNews.length) {
    newsEl.innerHTML = '<div class="empty-state">No recent security news matches your selected tools.</div>';
  } else {
    newsEl.innerHTML = filteredNews.map((n) => {
      const tags = n.hits.map((t) => '<span class="badge tool">' + esc(t) + '</span>').join("");
      return `<article class="news-card">
        <div class="badge-group">
          <span class="badge">${esc(n.source)}</span>
          ${tags}
        </div>
        <a href="${esc(n.link)}" target="_blank" rel="noopener noreferrer">${esc(n.title)} ↗</a>
        <p class="news-summary">${esc(n.summary)}</p>
      </article>`;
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
