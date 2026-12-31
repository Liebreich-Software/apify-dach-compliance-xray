# DACH Compliance X-Ray - BFSG / WCAG 2.2 AA, § 5 DDG Impressum & Security Headers Auditor

Deterministic audit of DACH domains (and any public HTTPS domain) for three risk blocks:

1. **BFSG / WCAG 2.2 AA quick-check** - `<html lang>`, `<title>`, `<h1>`, missing `img alt`, empty buttons/links, form fields without label, viewport zoom lock (`user-scalable=no`).
2. **German § 5 DDG legal links** - live `/impressum`, `/datenschutz`, `/barrierefreiheit` (accessibility statement) links in header/footer text.
3. **HTTP security & transport hygiene** - HTTPS redirect, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` / CSP `frame-ancestors`, `Referrer-Policy`.

Output per domain: deterministic `complianceScore` (0-100), `bfsgRisk` (`LOW`/`MEDIUM`/`HIGH`), exact `issues[]` list with remediation guidance. Heuristic over fetched HTML + headers - no legal advice, no BFSG conformity proof. Manual audit required.

## Input

```json
{
  "urls": ["https://example.com"],
  "maxConcurrency": 5,
  "timeoutSeconds": 10,
  "respectRobotsTxt": true,
  "maxTargets": 200,
  "maxTotalChargeUsd": 0
}
```

- `urls`: public HTTPS domains/URLs. Bare domains are upgraded to `https://`. SSRF-hardened fetching: private/loopback/link-local/CGNAT/metadata IPs, credentials, non-443 ports and internal hosts are hard-blocked; DNS is pinned with TLS SNI verification; every redirect hop is re-validated; polite identifying User-Agent; strict 10s timeout (configurable, hard cap 30s); robots.txt (RFC 9309) respected; bot walls/CAPTCHAs never bypassed.
- `inlinePages`: `[{url, html, headers}]` audited in-memory with no network and no billing (tests/smoke mode).

## Output

- **Dataset (overview):** one row per domain - status, score, risk, issue counts, billing status.
- `DOMAIN_AUDIT.csv` - one row per domain (UTF-8 BOM, OWASP CWE-1236 safe, `text/csv`).
- `ISSUES_DETAIL.csv` - one row per issue with fix guidance.
- `AUDIT_SUMMARY.json` - aggregate counts and PPE billing summary.
- `AUDIT_REPORT.html` / `AUDIT_REPORT.txt` - printable reports.

## Pricing - Pay-Per-Event

| Event | Price (USD) | When charged |
| --- | --- | --- |
| `apify-actor-start` | platform minimum | Never charged by this Actor code |
| `domain-audited` | 0.05 USD | Only after a domain was successfully fetched and audited (50 USD / 1,000 domains) |

Never billed: `SSRF_BLOCKED`, `INVALID_URL`, `SKIPPED_ROBOTS`, `BOT_WALL`, `FETCH_ERROR`, `BUDGET_SKIPPED`, and all inline/local audits. Local runs without Apify PPE environment use a safe no-charge fallback in the charge tracker.

## Security

- SSRF-hardened fetching (see `src/http_guard.py`): HTTPS/443 only, no embedded credentials, private/loopback/link-local/CGNAT/benchmark/metadata IPs blocked, DNS pinned, redirect hops re-validated, response sizes capped, gzip-bomb safe.
- robots.txt respected; bot walls and CAPTCHAs are never bypassed.
- Outputs redact secret-shaped strings and emails; CSV cells neutralize formula injection.

## Local run

```bash
pip install -r requirements.txt
python3 -m src --local-input input.json --out-dir ./out
python3 -m pytest tests/ -q
```

## Repository

github.com/Liebreich-Software/apify-dach-compliance-xray
