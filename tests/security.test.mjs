import test from "node:test";
import assert from "node:assert/strict";
import { escapeHtml, isSafeHttpsUrl, isValidEmail, matchStackKeywords } from "../src/security.mjs";
import { scoreVulnerability } from "../src/scoring.mjs";

const NOW = Date.parse("2026-12-11T12:00:00Z");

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

test("stress: brand-new Windows zero-day with 0% EPSS is CRITICAL", () => {
  const res = scoreVulnerability({
    dateAdded: "2026-12-10",
    dueDate: "2026-12-31",
    epss: 0.0,
    percentile: 0.0,
    knownRansomwareCampaignUse: "Unknown",
    shortDescription: "Microsoft Windows elevation of privilege vulnerability."
  }, NOW);
  assert.equal(res.level, "critical");
  assert.equal(res.tier, 3);
});

test("stress: 60-day-old overdue KEV with low EPSS does NOT falsely trigger CRITICAL", () => {
  const res = scoreVulnerability({
    dateAdded: "2026-10-01",
    dueDate: "2026-10-22",
    epss: 0.02,
    percentile: 0.45,
    knownRansomwareCampaignUse: "Unknown",
    shortDescription: "Minor local information disclosure."
  }, NOW);
  assert.equal(res.level, "elevated");
  assert.equal(res.isOverdue, true);
});
