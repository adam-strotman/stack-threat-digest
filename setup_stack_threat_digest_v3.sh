#!/usr/bin/env bash
set -euo pipefail

echo "Cleaning all previous source, build, and script files..."
rm -rf src public tests functions dist setup_stack_threat_digest.sh setup_stack_threat_digest_v2.sh

echo "Scaffolding v3: Modern SaaS UI — Stack-Aware Daily Threat Digest..."
mkdir -p src public tests functions/api .github/workflows

# 1. package.json
cat << 'EOF' > package.json
{
  "name": "stack-aware-threat-digest",
  "version": "3.0.0",
  "private": true,
  "type": "module",
  "description": "Modern, zero-dependency CISA KEV, FIRST EPSS, and Cyber RSS threat digest with interactive tech stack filtering and email alerts.",
  "scripts": {
    "test": "node --test tests/*.test.mjs",
    "build": "npm test && node src/build.mjs",
    "preview": "npx --yes serve dist -l 8080"
  },
  "engines": {
    "node": ">=20.0.0"
  }
}
EOF

# 2. my_tech_stack.json
cat << 'EOF' > my_tech_stack.json
{
  "organization": "ThreatDigest",
  "default_pills": [
    "Windows",
    "Linux",
    "macOS",
    "Chrome",
    "Microsoft",
    "Apple",
    "Fortinet",
    "Palo Alto",
    "Cisco",
    "Okta",
    "VMware",
    "Ivanti",
    "Docker",
    "Kubernetes",
    "AWS",
    "Apache",
    "Nginx"
  ],
  "rss_feeds": [
    {
      "name": "CISA Advisories",
      "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"
    },
    {
      "name": "BleepingComputer",
      "url": "https://www.bleepingcomputer.com/feed/"
    },
    {
      "name": "The Hacker News",
      "url": "https://feeds.feedburner.com/TheHackersNews"
    }
  ]
}
EOF

# 3. public/_headers (Strict CSP — zero external scripts, zero inline styles)
cat << 'EOF' > public/_headers
/*
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
EOF

# 4. src/security.mjs
cat << 'EOF' > src/security.mjs
export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function isValidEmail(email) {
  const s = String(email || "").trim();
  return s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s);
}

export function isSafeHttpsUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl).trim());
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
      host === "169.254.169.254"
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function matchStackKeywords(text, keywords) {
  const haystack = String(text || "");
  if (!haystack || !Array.isArray(keywords)) return [];
  const hits = [];
  for (const kw of keywords) {
    const clean = String(kw || "").trim();
    if (!clean) continue;
    const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(`\\b${escaped}\\b`, "i");
    if (regex.test(haystack)) {
      hits.push(clean);
    }
  }
  return hits;
}
EOF

# 5. src/config.mjs
cat << 'EOF' > src/config.mjs
import fs from "node:fs";
import path from "node:path";
import { isSafeHttpsUrl } from "./security.mjs";

export function loadConfig(configPath = path.resolve("my_tech_stack.json")) {
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(raw);

  if (!parsed || typeof parsed !== "object") {
    throw new Error("Invalid config: expected JSON object.");
  }
  const pills = Array.isArray(parsed.default_pills) ? parsed.default_pills : [];
  if (pills.length === 0) {
    throw new Error("Invalid config: default_pills must be a non-empty array.");
  }
  const feeds = (Array.isArray(parsed.rss_feeds) ? parsed.rss_feeds : []).map((f) => {
    const name = String(f?.name || "Unnamed Feed").trim();
    const url = String(f?.url || "").trim();
    if (!isSafeHttpsUrl(url)) {
      throw new Error(`Unsafe RSS feed URL rejected: ${url}`);
    }
    return { name, url };
  });

  return {
    organization: String(parsed.organization || "ThreatDigest").trim(),
    defaultPills: [...new Set(pills.map((k) => String(k).trim()).filter(Boolean))],
    feeds
  };
}
EOF

# 6. src/ingest.mjs
cat << 'EOF' > src/ingest.mjs
import { isSafeHttpsUrl } from "./security.mjs";

const CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_BYTES = 15 * 1024 * 1024;

export async function safeFetchText(url, timeoutMs = 15000) {
  if (!isSafeHttpsUrl(url)) {
    throw new Error(`Blocked unsafe URL: ${url}`);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      redirect: "follow",
      headers: {
        "User-Agent": "StackAwareThreatDigest/3.0 (+https://github.com)",
        "Accept": "application/json, application/xml, text/xml, */*"
      }
    });

    if (resp.url && !isSafeHttpsUrl(resp.url)) {
      throw new Error(`Redirected to unsafe URL: ${resp.url}`);
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} fetching ${url}`);
    }

    const reader = resp.body?.getReader();
    if (!reader) return await resp.text();

    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BYTES) {
        throw new Error(`Response exceeded ${MAX_BYTES} byte limit for ${url}`);
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder("utf-8").decode(merged);
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchCisaKev() {
  const raw = await safeFetchText(CISA_KEV_URL);
  const parsed = JSON.parse(raw);
  return {
    catalogVersion: parsed.catalogVersion || "unknown",
    dateReleased: parsed.dateReleased || new Date().toISOString(),
    vulnerabilities: Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : []
  };
}

function decodeXmlEntities(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, "\"")
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export async function fetchRssFeed(feed) {
  try {
    const xml = await safeFetchText(feed.url);
    const items = [];
    const itemRegex = /<(?:item|entry)\b[^>]*>([\s\S]*?)<\/(?:item|entry)>/gi;
    let match;
    while ((match = itemRegex.exec(xml)) !== null && items.length < 25) {
      const block = match[1];
      const titleMatch = block.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
      const linkHrefMatch = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i);
      const linkTagMatch = block.match(/<link\b[^>]*>([\s\S]*?)<\/link>/i);
      const pubMatch = block.match(/<(?:pubDate|updated|published)\b[^>]*>([\s\S]*?)<\/(?:pubDate|updated|published)>/i);
      const descMatch = block.match(/<(?:description|summary)\b[^>]*>([\s\S]*?)<\/(?:description|summary)>/i);

      const title = decodeXmlEntities(titleMatch?.[1] || "Untitled");
      const rawLink = (linkHrefMatch?.[1] || linkTagMatch?.[1] || "").trim();
      const safeLink = isSafeHttpsUrl(rawLink) ? rawLink : "";
      const pubDate = decodeXmlEntities(pubMatch?.[1] || "");
      const summary = decodeXmlEntities(descMatch?.[1] || "").slice(0, 280);

      if (title && safeLink) {
        items.push({ source: feed.name, title, link: safeLink, pubDate, summary });
      }
    }
    return items;
  } catch (err) {
    console.warn(`[WARN] Feed failed (${feed.name}): ${err.message}`);
    return [];
  }
}
EOF

# 7. src/enrich.mjs
cat << 'EOF' > src/enrich.mjs
import { safeFetchText } from "./ingest.mjs";

const EPSS_API = "https://api.first.org/data/v1/epss";

export async function fetchEpssScores(cveList) {
  const map = new Map();
  if (!cveList.length) return map;

  for (let i = 0; i < cveList.length; i += 80) {
    const batch = cveList.slice(i, i + 80);
    const url = `${EPSS_API}?cve=${encodeURIComponent(batch.join(","))}`;
    try {
      const raw = await safeFetchText(url, 12000);
      const parsed = JSON.parse(raw);
      for (const row of parsed.data || []) {
        if (row.cve) {
          map.set(row.cve.toUpperCase(), {
            epss: Number(row.epss || 0),
            percentile: Number(row.percentile || 0)
          });
        }
      }
    } catch (err) {
      console.warn(`[WARN] EPSS batch lookup failed: ${err.message}`);
    }
  }
  return map;
}

export async function buildDigestData({ config, kevCatalog, rssItems }) {
  const now = new Date();
  const cutoffMs = 90 * 24 * 60 * 60 * 1000;

  const recentKev = kevCatalog.vulnerabilities
    .filter((v) => {
      const addedMs = Date.parse(v.dateAdded || "");
      return !Number.isNaN(addedMs) && (now.getTime() - addedMs) <= cutoffMs;
    })
    .sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)))
    .slice(0, 120);

  const cves = recentKev.map((v) => String(v.cveID).toUpperCase());
  const epssMap = await fetchEpssScores(cves);

  const enrichedKev = recentKev.map((v) => {
    const cve = String(v.cveID).toUpperCase();
    const epssInfo = epssMap.get(cve) || { epss: 0, percentile: 0 };
    return {
      cve,
      vendorProject: v.vendorProject || "Unknown",
      product: v.product || "Unknown",
      vulnerabilityName: v.vulnerabilityName || "",
      dateAdded: v.dateAdded || "",
      dueDate: v.dueDate || "",
      requiredAction: v.requiredAction || "",
      knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || "Unknown",
      shortDescription: v.shortDescription || "",
      epss: epssInfo.epss,
      percentile: epssInfo.percentile
    };
  });

  enrichedKev.sort((a, b) => b.epss - a.epss || b.dateAdded.localeCompare(a.dateAdded));

  return {
    generatedAt: now.toISOString(),
    organization: config.organization,
    catalogVersion: kevCatalog.catalogVersion,
    defaultPills: config.defaultPills,
    vulnerabilities: enrichedKev,
    news: rssItems.slice(0, 50)
  };
}
EOF

# 8. src/render.mjs (Modern shadcn/Linear-inspired UI — Zero AI, Zero Inline Styles)
cat << 'EOF' > src/render.mjs
import fs from "node:fs";
import path from "node:path";
import { escapeHtml } from "./security.mjs";

export function renderSite(digest, distDir = path.resolve("dist")) {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  fs.copyFileSync(path.resolve("public/_headers"), path.join(distDir, "_headers"));
  fs.writeFileSync(path.join(distDir, "digest.json"), JSON.stringify(digest, null, 2), "utf8");

  const stylesCss = `:root {
  --bg: #09090b;
  --surface: #111114;
  --surface-hover: #18181b;
  --border: #27272a;
  --border-strong: #3f3f46;
  --text: #fafafa;
  --text-muted: #a1a1aa;
  --primary: #3b82f6;
  --primary-hover: #2563eb;
  --danger: #ef4444;
  --danger-bg: rgba(239, 68, 68, 0.12);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.12);
  --ok: #10b981;
  --ok-bg: rgba(16, 185, 129, 0.12);
  --radius: 10px;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}

/* Top Navigation */
.navbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: rgba(9, 9, 11, 0.85);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
}
.nav-inner {
  max-width: 1120px;
  margin: 0 auto;
  padding: 14px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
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
  box-shadow: 0 0 0 3px var(--ok-bg);
}
.nav-meta {
  display: flex;
  align-items: center;
  gap: 14px;
  font-size: 0.82rem;
  color: var(--text-muted);
}

/* Main Container */
.container {
  max-width: 1120px;
  margin: 0 auto;
  padding: 28px 20px 80px;
}

/* Buttons & Inputs */
button {
  font-family: inherit;
  cursor: pointer;
  border-radius: 8px;
  font-weight: 600;
  font-size: 0.86rem;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}
.btn-primary {
  background: var(--text);
  color: var(--bg);
  border: 1px solid var(--text);
  padding: 8px 14px;
}
.btn-primary:hover { background: #e4e4e7; }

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

/* Tech Stack Selector Panel */
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  margin-bottom: 22px;
}
.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 12px;
}
.panel-title {
  font-size: 0.92rem;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 8px;
}
.count-chip {
  background: var(--surface-hover);
  border: 1px solid var(--border);
  color: var(--text-muted);
  font-size: 0.75rem;
  padding: 2px 8px;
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
  padding: 5px 12px;
  font-size: 0.82rem;
  font-weight: 500;
}
.pill-btn:hover {
  border-color: var(--border-strong);
  color: var(--text);
}
.pill-btn.active {
  background: var(--primary);
  color: #ffffff;
  border-color: var(--primary);
}
.add-tool-row {
  display: flex;
  gap: 8px;
  max-width: 440px;
}
.add-tool-row input { flex: 1; }

/* KPI Grid */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 14px;
  margin-bottom: 24px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 18px;
}
.kpi-label {
  font-size: 0.78rem;
  font-weight: 500;
  color: var(--text-muted);
  margin-bottom: 6px;
}
.kpi-value {
  font-size: 1.75rem;
  font-weight: 700;
  letter-spacing: -0.03em;
}
.kpi-value.danger { color: var(--danger); }
.kpi-value.warn { color: var(--warn); }

/* Toolbar (Tabs + Search + Sort) */
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 18px;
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
  padding: 6px 14px;
  border-radius: 6px;
  font-size: 0.85rem;
}
.tab-btn.active {
  background: var(--surface-hover);
  color: var(--text);
}
.toolbar-right {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  flex: 1;
  justify-content: flex-end;
  min-width: 260px;
}
.toolbar-right input[type="search"] {
  flex: 1;
  max-width: 340px;
  min-width: 180px;
}

/* Vulnerability Cards */
.card-list { display: flex; flex-direction: column; gap: 12px; }
.vuln-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 3px solid var(--primary);
  border-radius: var(--radius);
  padding: 18px 20px;
  transition: border-color 0.15s ease;
}
.vuln-card:hover { border-color: var(--border-strong); }
.vuln-card.sev-high { border-left-color: var(--danger); }
.vuln-card.sev-med { border-left-color: var(--warn); }

.vuln-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
}
.badge-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.badge {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-hover);
  color: var(--text-muted);
}
.badge.cve {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--text);
  text-decoration: none;
}
.badge.cve:hover { border-color: var(--primary); color: var(--primary); }
.badge.ransom { background: var(--danger-bg); border-color: rgba(239,68,68,0.35); color: #fca5a5; }
.badge.tool { background: rgba(59,130,246,0.14); border-color: rgba(59,130,246,0.35); color: #93c5fd; }

.vuln-title {
  margin: 0 0 6px;
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.vuln-desc {
  margin: 0 0 12px;
  font-size: 0.9rem;
  color: #d4d4d8;
}
.epss-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
  font-size: 0.82rem;
  color: var(--text-muted);
}
progress.epss-meter {
  appearance: none;
  width: 140px;
  height: 6px;
  border: none;
  border-radius: 999px;
  background: var(--surface-hover);
  overflow: hidden;
}
progress.epss-meter::-webkit-progress-bar { background: var(--surface-hover); border-radius: 999px; }
progress.epss-meter::-webkit-progress-value { background: var(--danger); border-radius: 999px; }
progress.epss-meter::-moz-progress-bar { background: var(--danger); border-radius: 999px; }

.action-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 0.84rem;
  color: var(--text-muted);
}
.action-box strong { color: var(--text); }

/* News Cards */
.news-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 18px;
}
.news-card a {
  color: var(--text);
  text-decoration: none;
  font-weight: 600;
  font-size: 0.98rem;
}
.news-card a:hover { color: var(--primary); }
.news-summary { margin: 6px 0 0; font-size: 0.86rem; color: var(--text-muted); }

/* Empty State */
.empty-state {
  text-align: center;
  padding: 48px 20px;
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: var(--radius);
  color: var(--text-muted);
}

/* Modal Dialog */
dialog.modal {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  padding: 24px;
  max-width: 440px;
  width: calc(100% - 32px);
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.6);
}
dialog.modal::backdrop {
  background: rgba(0, 0, 0, 0.72);
  backdrop-filter: blur(4px);
}
.modal-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
}
.modal-head h2 { margin: 0; font-size: 1.15rem; }
.modal-form { display: flex; flex-direction: column; gap: 12px; margin-top: 14px; }
.modal-form label { font-size: 0.82rem; color: var(--text-muted); display: flex; flex-direction: column; gap: 6px; }
.status-msg { font-size: 0.84rem; min-height: 20px; color: var(--ok); }
.status-msg.err { color: #fca5a5; }

/* Toast */
.toast {
  position: fixed;
  bottom: 20px;
  right: 20px;
  background: var(--text);
  color: var(--bg);
  padding: 10px 16px;
  border-radius: 8px;
  font-size: 0.85rem;
  font-weight: 600;
  opacity: 0;
  pointer-events: none;
  transform: translateY(8px);
  transition: opacity 0.2s ease, transform 0.2s ease;
}
.toast.show { opacity: 1; transform: translateY(0); }
.hidden { display: none; }
`;

  const appJs = `const STORAGE_KEY = "threat_digest_selected_stack_v3";
const CUSTOM_PILLS_KEY = "threat_digest_custom_pills_v3";

let digestData = null;
let selectedTools = new Set();
let allPills = [];
let activeTab = "vulns";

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
      if (selectedTools.has(tool)) {
        selectedTools.delete(tool);
      } else {
        selectedTools.add(tool);
      }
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

  let filteredVulns = digestData.vulnerabilities
    .map((v) => {
      const blob = v.cve + " " + v.vendorProject + " " + v.product + " " + v.vulnerabilityName + " " + v.shortDescription;
      const hits = matchesAny(blob, activeList);
      return { ...v, hits, blobLower: blob.toLowerCase() };
    })
    .filter((v) => {
      if (activeList.length > 0 && v.hits.length === 0) return false;
      if (query && !v.blobLower.includes(query)) return false;
      return true;
    });

  if (sortBy === "newest") {
    filteredVulns.sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)));
  } else if (sortBy === "due") {
    filteredVulns.sort((a, b) => String(a.dueDate).localeCompare(String(b.dueDate)));
  } else {
    filteredVulns.sort((a, b) => b.epss - a.epss || String(b.dateAdded).localeCompare(String(a.dateAdded)));
  }

  const filteredNews = digestData.news
    .map((n) => {
      const blob = n.title + " " + n.summary;
      const hits = matchesAny(blob, activeList);
      return { ...n, hits, blobLower: blob.toLowerCase() };
    })
    .filter((n) => {
      if (activeList.length > 0 && n.hits.length === 0) return false;
      if (query && !n.blobLower.includes(query)) return false;
      return true;
    });

  // Update KPIs & Tab counts
  document.getElementById("kpiKev").textContent = filteredVulns.length;
  document.getElementById("kpiEpss").textContent = filteredVulns.filter((v) => v.epss >= 0.5).length;
  document.getElementById("kpiRansom").textContent = filteredVulns.filter((v) => v.knownRansomwareCampaignUse === "Known").length;
  document.getElementById("kpiNews").textContent = filteredNews.length;
  document.getElementById("tabVulnsCount").textContent = filteredVulns.length;
  document.getElementById("tabNewsCount").textContent = filteredNews.length;

  // Render Vulnerabilities
  const vulnEl = document.getElementById("vulnList");
  if (!filteredVulns.length) {
    vulnEl.innerHTML = '<div class="empty-state">No recent CISA KEV vulnerabilities match your current filter. Click <strong>Clear</strong> above to view all entries.</div>';
  } else {
    vulnEl.innerHTML = filteredVulns.map((v) => {
      const epssPct = (v.epss * 100).toFixed(1);
      const epssVal = Math.max(2, Math.min(100, Math.round(v.epss * 100)));
      const sevClass = v.knownRansomwareCampaignUse === "Known" || v.epss >= 0.5 ? " sev-high" : v.epss >= 0.15 ? " sev-med" : "";
      const toolsHtml = v.hits.map((t) => '<span class="badge tool">' + esc(t) + '</span>').join("");
      const ransomHtml = v.knownRansomwareCampaignUse === "Known" ? '<span class="badge ransom">Ransomware Linked</span>' : "";

      return \`<article class="vuln-card\${sevClass}">
        <div class="vuln-top">
          <div class="badge-group">
            <a class="badge cve" href="https://nvd.nist.gov/vuln/detail/\${encodeURIComponent(v.cve)}" target="_blank" rel="noopener noreferrer">\${esc(v.cve)} ↗</a>
            \${ransomHtml}
            \${toolsHtml}
          </div>
          <span class="badge">Patch Due: \${esc(v.dueDate)}</span>
        </div>
        <h3 class="vuln-title">\${esc(v.vendorProject)} — \${esc(v.product)}</h3>
        <p class="vuln-desc">\${esc(v.shortDescription)}</p>
        <div class="epss-row">
          <span>30-Day Exploit Probability (EPSS): <strong>\${esc(epssPct)}%</strong></span>
          <progress class="epss-meter" max="100" value="\${epssVal}"></progress>
          <span>Added \${esc(v.dateAdded)}</span>
        </div>
        <div class="action-box"><strong>Required Action:</strong> \${esc(v.requiredAction)}</div>
      </article>\`;
    }).join("");
  }

  // Render News
  const newsEl = document.getElementById("newsList");
  if (!filteredNews.length) {
    newsEl.innerHTML = '<div class="empty-state">No security news articles match your current filter.</div>';
  } else {
    newsEl.innerHTML = filteredNews.map((n) => {
      const tags = n.hits.map((t) => '<span class="badge tool">' + esc(t) + '</span>').join("");
      return \`<article class="news-card">
        <div class="badge-group" style="margin-bottom:6px;">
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
  const resp = await fetch("./digest.json");
  digestData = await resp.json();

  const savedCustom = JSON.parse(localStorage.getItem(CUSTOM_PILLS_KEY) || "[]");
  allPills = [...new Set([...digestData.defaultPills, ...savedCustom])];

  const savedSelected = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
  selectedTools = new Set(savedSelected);

  // Controls
  document.getElementById("searchInput").addEventListener("input", renderDashboard);
  document.getElementById("sortSelect").addEventListener("change", renderDashboard);

  document.getElementById("clearStackBtn").addEventListener("click", () => {
    selectedTools.clear();
    saveState();
    renderPills();
    renderDashboard();
    showToast("Cleared filters — showing all vulnerabilities");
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

  // Tabs
  const tabVulns = document.getElementById("tabVulns");
  const tabNews = document.getElementById("tabNews");
  const vulnList = document.getElementById("vulnList");
  const newsList = document.getElementById("newsList");

  tabVulns.addEventListener("click", () => {
    activeTab = "vulns";
    tabVulns.classList.add("active");
    tabNews.classList.remove("active");
    vulnList.classList.remove("hidden");
    newsList.classList.add("hidden");
  });

  tabNews.addEventListener("click", () => {
    activeTab = "news";
    tabNews.classList.add("active");
    tabVulns.classList.remove("active");
    newsList.classList.remove("hidden");
    vulnList.classList.add("hidden");
  });

  // Email Alert Modal
  const modal = document.getElementById("alertModal");
  document.getElementById("openAlertsBtn").addEventListener("click", () => {
    const summary = document.getElementById("modalStackSummary");
    summary.textContent = selectedTools.size
      ? "Monitoring: " + [...selectedTools].join(", ")
      : "Monitoring: All CISA KEV vulnerabilities (select pills to narrow)";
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

  const indexHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ThreatDigest — Stack-Aware Vulnerability &amp; Security Feed</title>
  <link rel="stylesheet" href="./styles.css" />
</head>
<body>
  <nav class="navbar">
    <div class="nav-inner">
      <div class="brand">
        <span class="live-dot"></span>
        <span>ThreatDigest</span>
      </div>
      <div class="nav-meta">
        <span>CISA KEV ${escapeHtml(digest.catalogVersion)}</span>
        <button id="openAlertsBtn" type="button" class="btn-primary">Email Alerts</button>
      </div>
    </div>
  </nav>

  <main class="container">
    <section class="panel">
      <div class="panel-header">
        <div class="panel-title">
          <span>Your Tech Stack</span>
          <span id="selectedCount" class="count-chip">Showing all</span>
        </div>
        <button id="clearStackBtn" type="button" class="btn-ghost">Clear</button>
      </div>
      <div id="stackBar" class="pill-grid"></div>
      <form id="addCustomForm" class="add-tool-row">
        <input id="customToolInput" type="text" placeholder="Add another tool (e.g., WordPress, Jenkins, SonicWall)..." />
        <button type="submit" class="btn-ghost">+ Add</button>
      </form>
    </section>

    <section class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Matching KEVs (90d)</div><div id="kpiKev" class="kpi-value">0</div></div>
      <div class="kpi-card"><div class="kpi-label">High EPSS (&ge; 50%)</div><div id="kpiEpss" class="kpi-value danger">0</div></div>
      <div class="kpi-card"><div class="kpi-label">Ransomware Linked</div><div id="kpiRansom" class="kpi-value warn">0</div></div>
      <div class="kpi-card"><div class="kpi-label">Matching News</div><div id="kpiNews" class="kpi-value">0</div></div>
    </section>

    <div class="toolbar">
      <div class="tabs">
        <button id="tabVulns" type="button" class="tab-btn active">Vulnerabilities (<span id="tabVulnsCount">0</span>)</button>
        <button id="tabNews" type="button" class="tab-btn">Security News (<span id="tabNewsCount">0</span>)</button>
      </div>
      <div class="toolbar-right">
        <input id="searchInput" type="search" placeholder="Search CVEs, vendors, products..." />
        <select id="sortSelect" aria-label="Sort vulnerabilities">
          <option value="epss">Sort: Highest EPSS Risk</option>
          <option value="newest">Sort: Newest Added</option>
          <option value="due">Sort: Soonest Patch Due</option>
        </select>
      </div>
    </div>

    <section id="vulnList" class="card-list"></section>
    <section id="newsList" class="card-list hidden"></section>
  </main>

  <dialog id="alertModal" class="modal">
    <div class="modal-head">
      <h2>Email Threat Alerts</h2>
      <button id="closeAlertsBtn" type="button" class="btn-ghost">✕</button>
    </div>
    <p id="modalStackSummary" class="kpi-label"></p>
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
EOF

# 9. src/build.mjs
cat << 'EOF' > src/build.mjs
import { loadConfig } from "./config.mjs";
import { fetchCisaKev, fetchRssFeed } from "./ingest.mjs";
import { buildDigestData } from "./enrich.mjs";
import { renderSite } from "./render.mjs";

async function main() {
  console.log("1/4 Loading my_tech_stack.json...");
  const config = loadConfig();

  console.log("2/4 Fetching live CISA KEV catalog & RSS feeds...");
  const [kevCatalog, ...feedResults] = await Promise.all([
    fetchCisaKev(),
    ...config.feeds.map((feed) => fetchRssFeed(feed))
  ]);
  const rssItems = feedResults.flat();

  console.log("3/4 Enriching recent KEV entries with FIRST EPSS...");
  const digest = await buildDigestData({ config, kevCatalog, rssItems });

  console.log("4/4 Rendering modern static site to dist/...");
  renderSite(digest);
  console.log(`Success! Generated ${digest.vulnerabilities.length} KEV entries and ${digest.news.length} news items in dist/.`);
}

main().catch((err) => {
  console.error("Build failed:", err);
  process.exit(1);
});
EOF

# 10. functions/api/subscribe.js
cat << 'EOF' > functions/api/subscribe.js
export async function onRequestPost(context) {
  try {
    const body = await context.request.json();
    const email = String(body?.email || "").trim().toLowerCase();
    const frequency = body?.frequency === "weekly" ? "weekly" : "daily";
    const stack = Array.isArray(body?.stack)
      ? body.stack.map((s) => String(s).trim()).filter(Boolean).slice(0, 25)
      : [];

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
      return Response.json({ error: "Please enter a valid email address." }, { status: 400 });
    }

    if (!context.env.SUBSCRIBERS_KV) {
      return Response.json(
        { error: "Email storage (SUBSCRIBERS_KV) is not bound in Cloudflare Pages yet." },
        { status: 503 }
      );
    }

    await context.env.SUBSCRIBERS_KV.put(
      `sub:${email}`,
      JSON.stringify({ email, frequency, stack, updatedAt: new Date().toISOString() })
    );

    return Response.json({
      ok: true,
      message: `Saved! ${email} will receive ${frequency} alerts for ${stack.length ? stack.join(", ") : "all CISA KEV updates"}.`
    });
  } catch {
    return Response.json({ error: "Invalid request payload." }, { status: 400 });
  }
}
EOF

# 11. tests/security.test.mjs
cat << 'EOF' > tests/security.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { escapeHtml, isSafeHttpsUrl, isValidEmail, matchStackKeywords } from "../src/security.mjs";

test("escapeHtml neutralizes HTML injection", () => {
  const escaped = escapeHtml(`<script>alert("xss")</script>'&`);
  assert.equal(escaped.includes("<"), false);
  assert.equal(escaped.includes("&quot;"), true);
});

test("isSafeHttpsUrl blocks HTTP and private IP SSRF targets", () => {
  assert.equal(isSafeHttpsUrl("https://www.cisa.gov/feeds/kev.json"), true);
  assert.equal(isSafeHttpsUrl("http://www.cisa.gov/feeds/kev.json"), false);
  assert.equal(isSafeHttpsUrl("https://169.254.169.254/latest/meta-data/"), false);
});

test("isValidEmail validates standard email addresses", () => {
  assert.equal(isValidEmail("user@example.com"), true);
  assert.equal(isValidEmail("bad-email"), false);
});

test("matchStackKeywords enforces word boundaries", () => {
  const hits = matchStackKeywords("Critical Windows and Linux kernel flaw", ["Windows", "Linux", "Cisco"]);
  assert.deepEqual(hits, ["Windows", "Linux"]);
});
EOF

# 12. .github/workflows/daily_digest.yml
cat << 'EOF' > .github/workflows/daily_digest.yml
name: Daily Threat Digest Refresh

on:
  schedule:
    - cron: "0 13 * * *"
  workflow_dispatch:

permissions:
  contents: write

jobs:
  build-and-commit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npm run build
      - run: |
          mkdir -p data
          cp dist/digest.json data/latest_digest.json
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add data/latest_digest.json
          git diff --cached --quiet || (git commit -m "chore: daily threat digest refresh" && git push)
EOF

chmod +x setup_stack_threat_digest_v3.sh
echo "v3 scaffold complete! Run: npm run build && npm run preview"