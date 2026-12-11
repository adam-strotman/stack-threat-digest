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
