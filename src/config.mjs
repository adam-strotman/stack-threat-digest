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
