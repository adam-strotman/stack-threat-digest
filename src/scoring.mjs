const CRITICAL_IMPACT_REGEX = /\b(remote code execution|rce|arbitrary code|command injection|authentication bypass|auth bypass|unauthenticated|pre-auth|deserialization|privilege escalation|elevation of privilege|out-of-bounds|use-after-free|buffer overflow|heap overflow|memory corruption|zero-day)\b/i;

export function scoreVulnerability(v, nowMs = Date.now()) {
  const dueMs = Date.parse(v.dueDate || "");
  const addedMs = Date.parse(v.dateAdded || "");
  const hasDue = !Number.isNaN(dueMs);
  const hasAdded = !Number.isNaN(addedMs);

  const daysUntilDue = hasDue ? (dueMs - nowMs) / 86400000 : 999;
  const windowDays = hasDue && hasAdded ? (dueMs - addedMs) / 86400000 : 999;
  const daysSinceAdded = hasAdded ? (nowMs - addedMs) / 86400000 : 999;

  const epss = Number(v.epss || 0);
  const percentile = Number(v.percentile || 0);
  const isRansomware = v.knownRansomwareCampaignUse === "Known";
  const isEmergencyWindow = windowDays > 0 && windowDays <= 7;
  const isImminentDue = daysUntilDue >= 0 && daysUntilDue <= 5;
  const isOverdue = hasDue && daysUntilDue < 0;
  const isNewKev = daysSinceAdded <= 14;
  const hasCriticalImpact = CRITICAL_IMPACT_REGEX.test(
    `${v.vulnerabilityName || ""} ${v.shortDescription || ""}`
  );

  // Tier 3: CRITICAL — ACT NOW
  if (
    isRansomware ||
    isEmergencyWindow ||
    isImminentDue ||
    percentile >= 0.95 ||
    epss >= 0.5 ||
    (isNewKev && hasCriticalImpact)
  ) {
    const reasons = [];
    if (isRansomware) reasons.push("Used in Ransomware");
    if (isEmergencyWindow) reasons.push("Emergency CISA Deadline");
    if (isImminentDue) reasons.push("Patch Due Within 5 Days");
    if (isNewKev && hasCriticalImpact) reasons.push("New Critical Zero-Day");
    if (percentile >= 0.95 || epss >= 0.5) reasons.push("Top 5% Exploit Risk");

    return {
      tier: 3,
      level: "critical",
      label: "CRITICAL — ACT NOW",
      reason: reasons[0] || "Active Exploitation",
      isOverdue
    };
  }

  // Tier 2: HIGH PRIORITY
  if (isNewKev || hasCriticalImpact || percentile >= 0.85 || epss >= 0.15) {
    const reasons = [];
    if (isNewKev) reasons.push("Recently Added to CISA KEV");
    if (hasCriticalImpact) reasons.push("High-Impact System Flaw");
    if (percentile >= 0.85 || epss >= 0.15) reasons.push("Elevated Exploit Activity");

    return {
      tier: 2,
      level: "high",
      label: "HIGH PRIORITY",
      reason: reasons[0] || "Confirmed Active Exploit",
      isOverdue
    };
  }

  // Tier 1: ELEVATED (KEV Floor — every item here is confirmed exploited in the wild)
  return {
    tier: 1,
    level: "elevated",
    label: isOverdue ? "ACTIVE EXPLOIT — PAST DUE" : "ACTIVE EXPLOIT",
    reason: isOverdue ? "Federal deadline passed" : "Confirmed exploited in the wild",
    isOverdue
  };
}
