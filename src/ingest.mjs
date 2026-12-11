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
