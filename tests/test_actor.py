"""RED+GREEN test suite for the DACH Compliance X-Ray Apify Actor.

RED tests catch real bugs/security violations:
  - SSRF targets (loopback/private/link-local/localhost) MUST be rejected,
  - bad HTML missing lang/alt/labels/legal links MUST flag exact issue codes,
  - security headers missing MUST be flagged,
  - viewport zoom lock MUST be flagged,
  - CSV formula injection MUST be neutralized,
  - blocked targets MUST never be billed.

GREEN tests assert correct behaviour: clean page scores >= 90 with LOW risk,
fetched audits bill exactly once per audited domain, CSVs carry UTF-8 BOM,
Actor metadata satisfies Store limits (description <= 300 chars).
"""

from __future__ import annotations

import asyncio
import csv
import datetime as dt
import io
import json
import pathlib
import sys

import pytest

ACTOR_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ACTOR_ROOT))

from src.auditor import audit_html_and_headers  # noqa: E402
from src.http_guard import FetchResult, normalize_and_validate_url  # noqa: E402
from src.main import EVENT_DOMAIN_AUDITED, ChargeTracker, run_audit  # noqa: E402
from src.reports import safe_csv_cell  # noqa: E402

NOW = dt.datetime(2026, 12, 31, 12, 0, tzinfo=dt.timezone.utc)

CLEAN_HTML = """<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Beispiel GmbH - Startseite</title>
</head>
<body>
<header><h1>Willkommen bei der Beispiel GmbH</h1>
<nav><a href="/impressum">Impressum</a> <a href="/datenschutz">Datenschutz</a> <a href="/barrierefreiheit">Barrierefreiheit</a></nav></header>
<main>
<img src="/logo.png" alt="Beispiel GmbH Logo">
<button type="button">Weiter</button>
<form><label for="email">E-Mail</label><input id="email" type="email"></form>
<a href="/kontakt">Kontakt aufnehmen</a>
</main>
</body>
</html>
"""

CLEAN_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
}

BAD_HTML = """<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width, user-scalable=no">
<title></title>
</head>
<body>
<img src="/hero.png">
<button type="button"></button>
<a href="/x"></a>
<form><input type="text" placeholder="Name"></form>
</body>
</html>
"""


def _run(coro):
    return asyncio.run(coro)


def _codes(audit: dict) -> set[str]:
    return {i["code"] for i in audit["issues"]}


# ---------------------------------------------------------------- RED tests

def test_red_ssrf_literals_and_private_ranges_blocked():
    for bad in (
        "http://127.0.0.1",
        "http://127.0.0.1/admin",
        "https://127.0.0.1/x",
        "https://10.0.0.5/x",
        "https://172.16.0.1/x",
        "https://172.31.255.255/x",
        "https://192.168.1.1/x",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/x",
        "https://localhost/x",
        "https://localhost:443/x",
        "https://user:pass@example.com/x",
        "https://example.com:8443/x",
        "file:///etc/passwd",
        "https://2130706433/x",
        "https://0x7f000001/x",
    ):
        with pytest.raises(Exception):
            normalize_and_validate_url(bad, resolve_dns=False)


def test_red_bad_html_missing_lang_alt_labels_legal_flagged_exact():
    audit = audit_html_and_headers(BAD_HTML, {}, final_url="https://example.com/", requested_url="https://example.com/")
    codes = _codes(audit)
    for expected in (
        "MISSING_HTML_LANG",
        "MISSING_TITLE",
        "MISSING_H1",
        "IMG_MISSING_ALT",
        "EMPTY_BUTTON",
        "EMPTY_LINK",
        "FORM_INPUT_WITHOUT_LABEL",
        "VIEWPORT_ZOOM_LOCK",
        "MISSING_IMPRESSUM_LINK",
        "MISSING_DATENSCHUTZ_LINK",
        "MISSING_ACCESSIBILITY_STATEMENT_LINK",
        "MISSING_HSTS",
        "MISSING_CSP",
        "MISSING_X_CONTENT_TYPE_OPTIONS",
        "MISSING_FRAME_PROTECTION",
        "MISSING_REFERRER_POLICY",
    ):
        assert expected in codes, f"{expected} must be flagged; got {sorted(codes)}"
    assert audit["complianceScore"] < 60
    assert audit["bfsgRisk"] == "HIGH"
    # Impressum is CRITICAL severity
    imp = [i for i in audit["issues"] if i["code"] == "MISSING_IMPRESSUM_LINK"][0]
    assert imp["severity"] == "CRITICAL"
    assert imp["category"] == "LEGAL_DDG"


def test_red_run_audit_ssrf_target_never_billed_and_no_fetch():
    fetch_calls: list[str] = []

    def fake_fetch(url, **kw):
        fetch_calls.append(url)
        raise AssertionError("SSRF-blocked target must never reach the fetcher")

    async def fake_charge(event_name, count, _key):
        return (count, False)

    out = _run(run_audit(
        {"urls": ["http://127.0.0.1"], "respectRobotsTxt": False},
        now=NOW, charge_fn=fake_charge, fetch_fn=fake_fetch,
    ))
    rec = out["datasetItems"][0]
    assert rec["status"] in ("SSRF_BLOCKED", "INVALID_URL")
    assert rec["billedEvent"] is None
    assert out["summary"]["billing"]["eventCounts"][EVENT_DOMAIN_AUDITED] == 0
    assert fetch_calls == []


def test_red_csv_formula_injection_neutralized():
    assert safe_csv_cell("=CMD|' /C calc'").startswith("'=")
    assert safe_csv_cell("+2+2").startswith("'+")
    out = _run(run_audit(
        {"inlinePages": [{"url": "https://example.com/", "html": BAD_HTML.replace("<title></title>", "<title>=CMD</title>"), "headers": {}}]},
        now=NOW,
    ))
    assert "\ufeff" in out["domainsCsv"][:1] or out["domainsCsv"].startswith("\ufeff")
    rows = list(csv.reader(io.StringIO(out["issuesCsv"].lstrip("\ufeff"))))
    assert rows[0][0] == "target"
    flat = "\n".join(",".join(r) for r in rows)
    assert "\n=CMD" not in flat
    assert "'=CMD" not in flat  # title text is not emitted; issue messages are fixed strings


def test_red_viewport_maximum_scale_lock_flagged():
    html = CLEAN_HTML.replace("width=device-width, initial-scale=1", "width=device-width, maximum-scale=1")
    audit = audit_html_and_headers(html, CLEAN_HEADERS, final_url="https://example.com/", requested_url="https://example.com/")
    assert "VIEWPORT_ZOOM_LOCK" in _codes(audit)


def test_red_frame_ancestors_satisfies_frame_protection():
    headers = dict(CLEAN_HEADERS)
    headers.pop("x-frame-options")
    audit = audit_html_and_headers(CLEAN_HTML, headers, final_url="https://example.com/", requested_url="https://example.com/")
    assert "MISSING_FRAME_PROTECTION" not in _codes(audit)


# -------------------------------------------------------------- GREEN tests

def test_green_clean_page_scores_at_least_90_low_risk():
    audit = audit_html_and_headers(CLEAN_HTML, CLEAN_HEADERS, final_url="https://example.com/", requested_url="https://example.com/")
    assert audit["issues"] == [], audit["issues"]
    assert audit["complianceScore"] >= 90
    assert audit["bfsgRisk"] == "LOW"
    assert audit["checks"]["htmlLang"] == "de"
    assert audit["checks"]["legalLinks"] == {"impressum": True, "datenschutz": True, "barrierefreiheit": True}
    assert audit["checks"]["securityHeaders"]["strictTransportSecurity"] is True


def test_green_inline_clean_and_bad_via_run_audit():
    out = _run(run_audit(
        {"inlinePages": [
            {"url": "https://clean.example.de/", "html": CLEAN_HTML, "headers": CLEAN_HEADERS},
            {"url": "https://bad.example.de/", "html": BAD_HTML, "headers": {}},
        ]},
        now=NOW,
    ))
    by_target = {r["target"]: r for r in out["datasetItems"]}
    clean = by_target["https://clean.example.de/"]
    assert clean["status"] == "AUDITED"
    assert clean["complianceScore"] >= 90
    assert clean["bfsgRisk"] == "LOW"
    assert clean["billedEvent"] is None  # inline audits are never billed
    bad = by_target["https://bad.example.de/"]
    assert bad["bfsgRisk"] == "HIGH"
    assert bad["complianceScore"] < 60
    assert out["summary"]["counts"]["audited"] == 2
    assert out["summary"]["counts"]["highRiskCount"] == 1


def test_green_fetched_audit_bills_exactly_once_per_domain():
    calls: list[tuple[str, int]] = []

    def fake_fetch(url, **kw):
        hdrs = dict(CLEAN_HEADERS)
        return FetchResult(
            ok=True, url=url, final_url=url, status_code=200, headers=hdrs,
            text=CLEAN_HTML, raw_bytes=len(CLEAN_HTML), decompressed_bytes=len(CLEAN_HTML),
            ttfb_ms=42, content_encoding="identity",
        )

    async def fake_charge(event_name, count, _key):
        calls.append((event_name, count))
        return (count, False)

    out = _run(run_audit(
        {"urls": ["https://example.com"], "respectRobotsTxt": False},
        now=NOW, charge_fn=fake_charge, fetch_fn=fake_fetch,
    ))
    rec = out["datasetItems"][0]
    assert rec["status"] == "AUDITED"
    assert rec["complianceScore"] >= 90
    assert rec["billedEvent"] == EVENT_DOMAIN_AUDITED
    assert calls == [(EVENT_DOMAIN_AUDITED, 1)]
    assert out["summary"]["billing"]["estimatedGrossUsd"] == 0.05
    # Idempotency: second charge_once for same key must not double-charge.
    tracker = ChargeTracker(charge_fn=fake_charge)
    assert _run(tracker.charge_once(EVENT_DOMAIN_AUDITED, "https://example.com/")) is True
    assert _run(tracker.charge_once(EVENT_DOMAIN_AUDITED, "https://example.com/")) is True
    assert len(calls) == 2  # one from run_audit + one from manual; duplicate was deduped


def test_green_actor_metadata_store_limits():
    actor_json = json.loads((ACTOR_ROOT / ".actor" / "actor.json").read_text(encoding="utf-8"))
    assert actor_json["name"] == "apify-dach-compliance-xray"
    assert len(actor_json["description"]) <= 300, len(actor_json["description"])
    assert actor_json_title_ok(actor_json)
    inp = json.loads((ACTOR_ROOT / ".actor" / "input_schema.json").read_text(encoding="utf-8"))
    assert inp["properties"]["urls"]["default"] == ["https://example.com"]
    assert inp["properties"]["maxConcurrency"]["default"] == 5
    assert EVENT_DOMAIN_AUDITED == "domain-audited"


def actor_json_title_ok(actor_json) -> bool:
    return bool(actor_json.get("title")) and len(actor_json["title"]) <= 100


def test_green_local_charge_fallback_without_ppe_env():
    # charge_fn=None (local CLI) must still count the audit without network billing.
    out = _run(run_audit(
        {"inlinePages": [{"url": "https://clean.example.de/", "html": CLEAN_HTML, "headers": CLEAN_HEADERS}]},
        now=NOW, charge_fn=None,
    ))
    assert out["datasetItems"][0]["status"] == "AUDITED"
    assert out["summary"]["billing"]["eventCounts"][EVENT_DOMAIN_AUDITED] == 0  # inline never billed


def test_green_csv_contracts():
    out = _run(run_audit(
        {"inlinePages": [{"url": "https://bad.example.de/", "html": BAD_HTML, "headers": {}}]},
        now=NOW,
    ))
    assert out["domainsCsv"].startswith("\ufeff")
    assert out["issuesCsv"].startswith("\ufeff")
    dom_rows = list(csv.DictReader(io.StringIO(out["domainsCsv"].lstrip("\ufeff"))))
    assert dom_rows[0]["target"] == "https://bad.example.de/"
    assert dom_rows[0]["bfsgRisk"] == "HIGH"
    assert dom_rows[0]["impressumFound"] == "false"
    iss_rows = list(csv.DictReader(io.StringIO(out["issuesCsv"].lstrip("\ufeff"))))
    codes = {r["code"] for r in iss_rows}
    assert "MISSING_IMPRESSUM_LINK" in codes
    assert "AUDIT_SUMMARY" not in out["textReport"]  # sanity: text report is audit content
    assert "DACH Compliance X-Ray" in out["textReport"]
    assert "<style>" in out["htmlReport"] and "<script" not in out["htmlReport"].lower()
