# ThreatDigest — Stack-Aware Daily Vulnerability & Security Feed

Live URL: https://stack-threat-digest.pages.dev/

A zero-dependency, security-hardened static web app that aggregates confirmed actively exploited vulnerabilities (**CISA KEV**), 30-day exploitation probabilities (**FIRST EPSS**), and live cybersecurity news feeds—filtered interactively by the technologies you actually use.

## Key Features
* **Interactive Tech Stack Filtering:** Clickable technology pills (Windows, Linux, Cisco, Fortinet, etc.) plus custom tool support, automatically saved in browser `localStorage`.
* **Industry-Aligned Urgency Scoring:** Evaluates threats using **CISA SSVC** principles, emergency patch deadlines (≤ 7 days), ransomware links, high-impact flaw detection (RCE, Auth Bypass, Privilege Escalation), and **FIRST EPSS percentiles**—preventing brand-new zero-days from being downgraded when EPSS scores are still calibrating.
* **Dynamic Security News Tab:** Pulls live articles from CISA Advisories, BleepingComputer, and The Hacker News with source filtering, stack matching, and live search.
* **Plain-English, Accessible UI:** High-contrast Light/Dark mode, clickable KPI filter cards, a collapsible 15-second quick guide, and direct `cve.org` record links.
* **Security-Hardened Architecture:** Zero third-party npm dependencies, automated `node:test` security and scoring stress tests, and strict Cloudflare Pages CSP headers (`script-src 'self'`, zero inline styles/scripts).
* **Automated Daily Refreshes & Email Alerts:** Rebuilds daily via GitHub Actions and includes a Cloudflare Pages Function (`/api/subscribe`) ready for Cloudflare KV + Resend email notifications.

## Data Sources
* [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
* [FIRST Exploit Prediction Scoring System (EPSS) API](https://www.first.org/epss/)
* RSS Feeds: CISA Advisories, BleepingComputer, and The Hacker News

## Local Development (Node.js 20+)
```bash
# Run unit tests, fetch live feeds, and build dist/
npm run build

# Preview locally on http://localhost:8080
npm run preview
```

## Deployment (Cloudflare Pages)
* **Build command:** `npm run build`
* **Build output directory:** `dist`
* **Environment variable:** `NODE_VERSION=20`
