"""CWE-1236 safe CSV builders and text/HTML reports for DACH Compliance X-Ray (stdlib only)."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import Any

_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,})",
    flags=re.I,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def scrub_secrets(value: Any) -> str:
    s = "" if value is None else str(value)
    s = _SECRET_RE.sub("[REDACTED]", s)
    s = _EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    return s


def safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        raw = ", ".join(str(x) for x in value)
    elif isinstance(value, dict):
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        raw = str(value)
    s = scrub_secrets(raw).replace("\r", " ").replace("\n", " ")
    if s and (s[0] in ("=", "+", "-", "@", "\t") or s.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + s
    return s


def _write_csv(headers: list[str], rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([safe_csv_cell(row.get(h, "")) for h in headers])
    return "\ufeff" + buf.getvalue()


def build_domains_csv(records: list[dict[str, Any]]) -> str:
    headers = [
        "target", "finalUrl", "status", "auditedAt", "complianceScore", "bfsgRisk",
        "issueCount", "criticalCount", "highCount", "impressumFound",
        "datenschutzFound", "barrierefreiheitFound", "billedEvent", "errorMessage",
    ]
    rows = []
    for r in records:
        legal = (r.get("checks") or {}).get("legalLinks") or {}
        rows.append(
            {
                "target": r.get("target", ""),
                "finalUrl": r.get("finalUrl"),
                "status": r.get("status", ""),
                "auditedAt": r.get("auditedAt", ""),
                "complianceScore": r.get("complianceScore"),
                "bfsgRisk": r.get("bfsgRisk"),
                "issueCount": len(r.get("issues") or []),
                "criticalCount": r.get("criticalCount", 0),
                "highCount": r.get("highCount", 0),
                "impressumFound": legal.get("impressum", False),
                "datenschutzFound": legal.get("datenschutz", False),
                "barrierefreiheitFound": legal.get("barrierefreiheit", False),
                "billedEvent": r.get("billedEvent"),
                "errorMessage": r.get("errorMessage"),
            }
        )
    return _write_csv(headers, rows)


def build_issues_csv(records: list[dict[str, Any]]) -> str:
    headers = ["target", "finalUrl", "code", "severity", "category", "message", "remediation"]
    rows: list[dict[str, Any]] = []
    for r in records:
        for it in r.get("issues") or []:
            rows.append(
                {
                    "target": r.get("target", ""),
                    "finalUrl": r.get("finalUrl"),
                    "code": it.get("code", ""),
                    "severity": it.get("severity", ""),
                    "category": it.get("category", ""),
                    "message": it.get("message", ""),
                    "remediation": it.get("remediation", ""),
                }
            )
    return _write_csv(headers, rows)


def render_text_report(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    c = summary.get("counts", {})
    lines = [
        "DACH Compliance X-Ray - BFSG/WCAG 2.2 AA, DDG & Security Headers Audit",
        f"Audit date: {summary.get('auditDate')}",
        f"Targets={c.get('totalTargets', 0)} audited={c.get('audited', 0)} "
        f"avgScore={c.get('avgComplianceScore')} highRisk={c.get('highRiskCount', 0)} "
        f"issues={c.get('totalIssues', 0)} billed={c.get('billedCount', 0)}",
        "",
    ]
    for r in records:
        lines.append(
            f"[{r.get('status')}] {r.get('target')} score={r.get('complianceScore')} "
            f"risk={r.get('bfsgRisk')} issues={len(r.get('issues') or [])} billed={r.get('billedEvent')}"
        )
        for it in r.get("issues") or []:
            lines.append(f"  - {it.get('severity')} {it.get('code')} ({it.get('category')}): {it.get('message')}")
            lines.append(f"    Fix: {it.get('remediation')}")
    return "\n".join(lines) + "\n"


_CSS = (
    "body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;"
    "margin:0;padding:24px;background:#f8f9fb;color:#0f172a;line-height:1.45}"
    ".wrap{max-width:1180px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:28px}"
    "h1{margin:0 0 6px;font-size:24px;letter-spacing:-0.01em}"
    ".sub{color:#475569;font-size:14px;margin:0 0 20px}"
    ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}"
    ".kpi{border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;background:#f8fafc}"
    ".kpi .lbl{font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:0.04em}"
    ".kpi .val{font-size:22px;font-weight:700;margin-top:4px;color:#0f172a}"
    "table{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0 22px}"
    "th,td{border-bottom:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}"
    "th{background:#f1f5f9;font-weight:600;color:#334155;font-size:12px}"
    ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
    ".b-CRITICAL{background:#fee2e2;color:#991b1b}.b-HIGH{background:#ffedd5;color:#9a3412}"
    ".b-MEDIUM{background:#fef9c3;color:#854d0e}.b-LOW{background:#dbeafe;color:#1e40af}"
    ".note{background:#eff6ff;border-left:4px solid #1d4ed8;padding:10px 14px;font-size:12.5px;color:#1e3a8a;margin:14px 0}"
    ".foot{font-size:12px;color:#64748b;margin-top:20px;border-top:1px solid #e2e8f0;padding-top:12px}"
)


def _badge(sev: str) -> str:
    return f"b-{sev}" if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "b-LOW"


def render_html_report(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    c = summary.get("counts", {})
    rows: list[str] = []
    for r in records:
        for it in r.get("issues") or []:
            sev = str(it.get("severity", ""))
            rows.append(
                "<tr>"
                f"<td><span class='badge {_badge(sev)}'>{html.escape(sev)}</span></td>"
                f"<td><code>{html.escape(str(it.get('code', '')))}</code><br>{html.escape(str(it.get('category', '')))}</td>"
                f"<td>{html.escape(str(r.get('target', '')))[:80]}<br>score {html.escape(str(r.get('complianceScore', '')))} / {html.escape(str(r.get('bfsgRisk', '')))}</td>"
                f"<td>{html.escape(str(it.get('message', '')))[:160]}</td>"
                f"<td>{html.escape(str(it.get('remediation', '')))[:220]}</td>"
                "</tr>"
            )
    body = "".join(rows) if rows else "<tr><td colspan='5'>No issues found.</td></tr>"
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n"
        f"<title>DACH Compliance X-Ray Report - {html.escape(str(summary.get('auditDate', '')))}</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        "<h1>DACH Compliance X-Ray</h1>\n"
        f"<p class=\"sub\">Audit date: {html.escape(str(summary.get('auditDate', '')))} - BFSG/WCAG 2.2 AA quick-check, "
        "§ 5 DDG legal links, HTTP security headers. Automated heuristic only - no legal advice.</p>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"lbl\">Targets</div><div class=\"val\">{c.get('totalTargets', 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Audited</div><div class=\"val\">{c.get('audited', 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Avg score</div><div class=\"val\">{c.get('avgComplianceScore')}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">HIGH risk</div><div class=\"val\">{c.get('highRiskCount', 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Issues</div><div class=\"val\">{c.get('totalIssues', 0)}</div></div>"
        "</div>\n"
        "<table><thead><tr><th>Severity</th><th>Code</th><th>Domain (score / risk)</th><th>Finding</th><th>Fix</th></tr></thead>"
        f"<tbody>{body}</tbody></table>\n"
        "<p class=\"note\">Scores are deterministic heuristics over fetched HTML and response headers. "
        "A low score does not prove a BFSG/DDG violation; a high score does not prove compliance. Manual audit required.</p>\n"
        "<p class=\"foot\">Generated by apify-dach-compliance-xray. No secrets collected; page text truncated.</p>\n"
        "</div>\n</body>\n</html>\n"
    )
