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
